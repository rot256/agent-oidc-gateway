package credservice

import (
	"filippo.io/age/plugin"
	"github.com/rot256/age-plugin-sym/sym"
)

// testSymRecipient is a valid sym recipient string. The tests encrypt with
// their own keyservice, so the passphrase it was made from does not matter.
var testSymRecipient = func() string {
	data, err := sym.NewRecipientData(sym.NewPassphrase([]byte("test recipient")))
	if err != nil {
		panic(err)
	}
	return plugin.EncodeRecipient(sym.PluginName, data)
}()
