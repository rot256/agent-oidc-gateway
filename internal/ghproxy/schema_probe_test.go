package ghproxy

import "testing"

func TestSchemaLoads(t *testing.T) {
	s, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	t.Log(len(s.Types), s.Query.Name, s.Mutation.Name)
}
