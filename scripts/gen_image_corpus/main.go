// Command gen_image_corpus writes testdata/tokenizer/image_corpus.txt: image
// headers (Go and x/image test images, truncated and mutated) with the
// dimensions Go Clodex's imagePatches path decodes from them. The Rust
// tokenizer's header parsers must agree on every line.
//
// Line format: "<width> <height>\t<base64 payload>" or "-\t<payload>" when
// image.DecodeConfig fails.
//
//	GOTOOLCHAIN=go1.26.12 GOPROXY=off go -C scripts run ./gen_image_corpus ../testdata/tokenizer/image_corpus.txt
package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"go/build"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	_ "golang.org/x/image/webp"
)

var rng = rand.New(rand.NewPCG(0x1a6e, 0xc0de))

// decode mirrors internal/tokenizer imagePatches up to DecodeConfig.
func decode(payload string) string {
	encoding := base64.StdEncoding
	if len(payload)%4 != 0 {
		encoding = base64.RawStdEncoding
	}
	c, _, err := image.DecodeConfig(base64.NewDecoder(encoding, strings.NewReader(payload)))
	if err != nil {
		return "-"
	}
	return fmt.Sprintf("%d %d", c.Width, c.Height)
}

func files() []string {
	goroot := filepath.Join(runtime.GOROOT(), "src", "image")
	var out []string
	for _, pattern := range []string{
		filepath.Join(goroot, "testdata", "*"),
		filepath.Join(goroot, "png", "testdata", "pngsuite", "*.png"),
		filepath.Join(goroot, "gif", "testdata", "*"),
	} {
		matches, _ := filepath.Glob(pattern)
		out = append(out, matches...)
	}
	pkg, err := build.Import("golang.org/x/image/webp", "", build.FindOnly)
	if err != nil {
		log.Fatal(err)
	}
	webp, _ := filepath.Glob(filepath.Join(pkg.Dir, "..", "testdata", "*.webp"))
	out = append(out, webp...)
	sort.Strings(out)
	return out
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: gen_image_corpus OUTPUT")
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	w := bufio.NewWriter(f)
	samples, decoded := 0, 0
	emit := func(data []byte, raw bool) {
		payload := base64.StdEncoding.EncodeToString(data)
		if raw {
			payload = base64.RawStdEncoding.EncodeToString(data)
		}
		result := decode(payload)
		if result != "-" {
			decoded++
		}
		samples++
		fmt.Fprintf(w, "%s\t%s\n", result, payload)
	}
	for _, path := range files() {
		data, err := os.ReadFile(path)
		if err != nil || len(data) < 8 {
			continue
		}
		head := data[:min(len(data), 1024)]
		emit(head, false)
		emit(head, true)
		prefix := data[:min(len(data), 256)]
		for range 6 {
			emit(prefix[:rng.IntN(len(prefix))], rng.IntN(2) == 0)
		}
		for range 14 {
			mutated := append([]byte(nil), prefix...)
			for range 1 + rng.IntN(2) {
				i := rng.IntN(min(len(mutated), []int{64, 256}[rng.IntN(2)]))
				switch rng.IntN(3) {
				case 0:
					mutated[i] = byte(rng.IntN(256))
				case 1:
					mutated[i] ^= 1 << rng.IntN(8)
				default:
					mutated[i] = []byte{0, 0xff, 0x7f, 0x80, 1}[rng.IntN(5)]
				}
			}
			emit(mutated, rng.IntN(2) == 0)
		}
	}
	// Corrupt base64 after a valid header: decoding stops at the bad quantum.
	pngHead, _ := os.ReadFile(filepath.Join(runtime.GOROOT(), "src", "image", "testdata", "video-001.png"))
	for cut := 4; cut <= 64; cut += 4 {
		payload := base64.StdEncoding.EncodeToString(pngHead[:96])[:cut] + "!!!!"
		samples++
		result := decode(payload)
		if result != "-" {
			decoded++
		}
		fmt.Fprintf(w, "%s\t%s\n", result, payload)
	}
	if err := w.Flush(); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "wrote %d samples, %d decodable\n", samples, decoded)
}
