// Command gen_o200k writes src/tokenizer/o200k_base.bin, the o200k_base BPE
// ranks from github.com/tiktoken-go/tokenizer v0.8.1 (the vocabulary Go
// Clodex compiles in).
//
// Format: for each rank 0, 1, 2, ... in order, one length byte followed by
// that many token bytes. Ranks are contiguous; special tokens are excluded.
//
//	GOTOOLCHAIN=go1.26.12 GOPROXY=off go -C scripts run ./gen_o200k ../src/tokenizer/o200k_base.bin
package main

import (
	"bufio"
	"fmt"
	"log"
	"os"

	tiktoken "github.com/tiktoken-go/tokenizer"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: gen_o200k OUTPUT")
	}
	codec, err := tiktoken.Get(tiktoken.O200kBase)
	if err != nil {
		log.Fatal(err)
	}
	out, err := os.Create(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	w := bufio.NewWriter(out)
	count := 0
	for id := uint(0); ; id++ {
		token, err := codec.Decode([]uint{id})
		if err != nil {
			break
		}
		if len(token) == 0 || len(token) > 255 {
			log.Fatalf("rank %d: unsupported length %d", id, len(token))
		}
		w.WriteByte(byte(len(token)))
		w.WriteString(token)
		count++
	}
	// Everything past the contiguous ranks must be a special token.
	for id := uint(count + 1); id < 300000; id++ {
		if token, err := codec.Decode([]uint{id}); err == nil {
			if token != "<|endoftext|>" && token != "<|endofprompt|>" {
				log.Fatalf("non-contiguous rank %d (%q)", id, token)
			}
		}
	}
	if err := w.Flush(); err != nil {
		log.Fatal(err)
	}
	if err := out.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "wrote %d ranks\n", count)
}
