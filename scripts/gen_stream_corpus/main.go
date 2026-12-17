// Regenerate from the Rust root with:
// scripts/gen_translate_corpus/run.sh ../Clodex src/anthropicstream/streams.jsonl gen_stream_corpus
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/Aotricx/Clodex/internal/anthropicstream"
	"github.com/Aotricx/Clodex/internal/codexstream"
	"github.com/Aotricx/Clodex/internal/fixtures"
	"github.com/Aotricx/Clodex/internal/reducer"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func message(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

// Each row represents one turn. Keep the Push boundaries, both errors, and
// the exact encoded bytes (including all newlines) alongside the result.
func main() {
	root := "../testdata"
	manifest, err := fixtures.Load(root)
	check(err)
	file, err := os.Create(os.Args[1])
	check(err)
	output := json.NewEncoder(file)
	for _, f := range manifest.Fixtures {
		data, err := os.ReadFile(filepath.Join(root, f.File))
		check(err)
		parser := codexstream.New(context.Background(), bytes.NewReader(data), codexstream.Options{})
		var events []codexstream.Event
		for {
			e, err := parser.Next()
			if err == io.EOF {
				break
			}
			check(err)
			events = append(events, e)
			if e.Terminal() {
				for _, stops := range [][]string{{}, {"Dane", "Go", "END"}} {
					replay(output, f.Name, events, stops)
				}
				events = nil
			}
		}
		if len(events) > 0 {
			panic("unterminated fixture")
		}
	}
	check(file.Close())
}

func replay(output *json.Encoder, name string, events []codexstream.Event, stops []string) {
	var sse bytes.Buffer
	enc, err := anthropicstream.New(&sse, anthropicstream.Options{MessageID: "msg_1", Model: "gpt", StopSequences: stops})
	check(err)
	red := reducer.New()
	var pushes []any
	for _, event := range events {
		out, err := red.Push(event)
		pushes = append(pushes, []any{out, message(err)})
		for _, e := range out {
			check(enc.Encode(e))
		}
	}
	result, err := red.Result()
	var buffered []byte
	var value any
	if err == nil {
		value = result
		truncated, _, err := anthropicstream.ApplyStops(result, stops)
		check(err)
		buffered, err = anthropicstream.MarshalBuffered("msg_1", "gpt", truncated)
		check(err)
	}
	check(output.Encode([]any{name, stops, pushes, value, message(err), sse.String(), string(buffered)}))
}
