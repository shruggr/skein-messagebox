package live

import (
	"bytes"
	"fmt"

	ipdagcbor "github.com/ipld/go-ipld-prime/codec/dagcbor"
	ipdagjson "github.com/ipld/go-ipld-prime/codec/dagjson"
	"github.com/ipld/go-ipld-prime/datamodel"
	"github.com/ipld/go-ipld-prime/node/basicnode"
)

// BodyText: the pushed `body` of a message whose body block (dag-cbor, as the app puts it) is block.
// A text string is pushed as it is (the standard server pushes the string the sender sent); anything
// else as its DAG-JSON text — what the app's listMessages renders inside {message: …} — so the
// stock client's live handler, which JSON-parses a string body and decrypts `encryptedMessage`, ends
// with what its list path ends with. The JSON send's body text is read as DAG-JSON by the app, so the
// stock client's encrypted body is stored as a map, not as text.
func BodyText(block []byte) (string, error) {
	nb := basicnode.Prototype.Any.NewBuilder()
	if err := ipdagcbor.Decode(nb, bytes.NewReader(block)); err != nil {
		return "", fmt.Errorf("the body block: %w", err)
	}
	n := nb.Build()
	if n.Kind() == datamodel.Kind_String {
		return n.AsString()
	}
	var b bytes.Buffer
	if err := ipdagjson.Encode(n, &b); err != nil {
		return "", fmt.Errorf("the body as DAG-JSON: %w", err)
	}
	return b.String(), nil
}
