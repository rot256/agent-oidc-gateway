package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type handoffTransport func(*http.Request) (*http.Response, error)

func (f handoffTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newHandoffManager(t *testing.T, transport handoffTransport) *Manager {
	t.Helper()
	m, err := New(&Config{
		AccountID: "test-account",
		EgressIPs: []string{"127.0.0.1/32"},
		Scopes:    map[string]Scope{"workers": {PermissionGroups: []string{"Workers Scripts Write"}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.api.http.Transport = handoffTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/permission_groups") {
			return handoffResponse(t, []permissionGroup{{
				ID:     "e086da7e2179491d91ee5f35b3ca210a",
				Name:   "Workers Scripts Write",
				Scopes: []string{accountLevel},
			}})
		}
		return transport(r)
	})
	return m
}

func handoffResponse(t *testing.T, result any) (*http.Response, error) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"success": true, "result": result})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
}

type handoffTokenInfo struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Value     string          `json:"value,omitempty"`
	Status    string          `json:"status"`
	Condition *tokenCondition `json:"condition,omitempty"`
}

func handoffCreated(t *testing.T, r *http.Request, id string) handoffTokenInfo {
	t.Helper()
	defer r.Body.Close()
	var req tokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		t.Fatal(err)
	}
	return handoffTokenInfo{ID: id, Name: req.Name, Value: "value-" + id, Status: "active", Condition: req.Condition}
}

func handoffMint(m *Manager, ctx context.Context, grant string) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := m.Token(ctx, context.Background(), grant, "workers", AccountTarget, time.Now().Add(time.Hour))
		done <- err
	}()
	return done
}

func TestConcurrencyOldCloudflareSweepFencesReplacementMint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listStarted := make(chan struct{})
		finishList := make(chan struct{})
		old := newHandoffManager(t, func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet {
				t.Errorf("retired sweep issued %s after its list", r.Method)
			}
			close(listStarted)
			<-finishList // Keep the API call in flight after cancellation.
			return handoffResponse(t, []tokenInfo{{ID: "orphan", Name: "gateway-default-gr_" + strings.Repeat("a", 64)}})
		})
		old.Start()
		<-listStarted

		created := make(chan struct{}, 2)
		newManager := func() *Manager {
			return newHandoffManager(t, func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost {
					created <- struct{}{}
					return handoffResponse(t, handoffCreated(t, r, "replacement"))
				}
				return handoffResponse(t, nil)
			})
		}
		var handoff Handoff
		second := newManager()
		handoff.Replace(old, second)
		second.Start()
		ctx, cancel := context.WithCancel(t.Context())
		canceled := handoffMint(second, ctx, "gr_"+strings.Repeat("b", 64))
		synctest.Wait()
		cancel()
		if err := <-canceled; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled mint: %v", err)
		}

		// Disable/re-enable while the oldest sweep is still unwinding.
		handoff.Replace(second, nil)
		third := newManager()
		handoff.Replace(nil, third)
		third.Start()
		minted := handoffMint(third, t.Context(), "gr_"+strings.Repeat("c", 64))
		time.Sleep(closeGrace + time.Second)
		synctest.Wait()
		if len(created) != 0 {
			t.Error("replacement minted before the old sweep joined")
		}
		close(finishList)
		if err := <-minted; err != nil {
			t.Errorf("replacement mint after sweep join: %v", err)
		}
		if len(created) != 1 {
			t.Errorf("create requests = %d, want 1", len(created))
		}
		third.Close()
		handoff.Wait()
	})
}

func TestConcurrencyOldCloudflareMintFencesReplacementSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		grant := "gr_" + strings.Repeat("a", 64)
		createdOld, createdNew := make(chan handoffTokenInfo, 1), make(chan handoffTokenInfo, 1)
		finishCreate := make(chan struct{})
		oldDeleted, swept, orphanDeleted := make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)
		old := newHandoffManager(t, func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodPost:
				info := handoffCreated(t, r, "old")
				createdOld <- info
				<-finishCreate
				return handoffResponse(t, info)
			case http.MethodDelete:
				if !strings.HasSuffix(r.URL.Path, "/old") {
					t.Errorf("old manager deleted %s", r.URL.Path)
				}
				oldDeleted <- struct{}{}
			}
			return handoffResponse(t, nil)
		})
		oldMint := handoffMint(old, t.Context(), grant)
		oldInfo := <-createdOld

		var nextStopping <-chan struct{}
		next := newHandoffManager(t, func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case http.MethodPost:
				info := handoffCreated(t, r, "new")
				createdNew <- info
				return handoffResponse(t, info)
			case http.MethodGet:
				swept <- struct{}{}
				if len(oldDeleted) == 0 {
					t.Error("replacement listed tokens before the old mint and cleanup finished")
				}
				return handoffResponse(t, []handoffTokenInfo{<-createdNew, {ID: "restart-orphan", Name: oldInfo.Name}})
			case http.MethodDelete:
				if strings.HasSuffix(r.URL.Path, "/restart-orphan") {
					orphanDeleted <- struct{}{}
				} else if !finished(nextStopping) {
					t.Errorf("sweeper attempted to delete held token %s", r.URL.Path)
				}
			}
			return handoffResponse(t, nil)
		})
		nextStopping = next.stopping
		var handoff Handoff
		handoff.Replace(old, next)
		next.Start()
		if err := <-handoffMint(next, t.Context(), grant); err != nil {
			t.Errorf("replacement mint while old mint drains: %v", err)
		}
		synctest.Wait()
		if len(swept) != 0 {
			t.Error("replacement swept while old mint was in flight")
		}
		close(finishCreate)
		if err := <-oldMint; !errors.Is(err, ErrGrantEnded) {
			t.Errorf("retired mint completed with %v", err)
		}
		<-swept
		synctest.Wait()
		if len(orphanDeleted) != 1 {
			t.Error("replacement sweep did not clean up the restart orphan")
		}
		next.Close()
		handoff.Wait()
	})
}
