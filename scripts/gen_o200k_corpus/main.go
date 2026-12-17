// Command gen_o200k_corpus writes testdata/tokenizer/o200k_corpus.bin: a
// deterministic, varied corpus tokenized by github.com/tiktoken-go/tokenizer
// v0.8.1 (o200k_base), which the Rust tokenizer must reproduce exactly.
//
// Format: repeated records of uvarint(len(text)), text bytes,
// uvarint(len(ids)), uvarint(id)... Text may be invalid UTF-8.
//
//	GOTOOLCHAIN=go1.26.12 GOPROXY=off go -C scripts run ./gen_o200k_corpus /path/to/Clodex ../testdata/tokenizer/o200k_corpus.bin
package main

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	tiktoken "github.com/tiktoken-go/tokenizer"
)

var rng = rand.New(rand.NewPCG(0x0200, 0xc0de))

// Characters chosen to exercise every class boundary of the o200k pattern.
var alphabet = []string{
	"a", "b", "z", "s", "t", "r", "e", "v", "m", "l", "d", "A", "S", "T", "R", "E", "V", "M", "L", "D",
	"ſ", "ß", "é", "É", "ǅ", "ǈ", "ʰ", "ˆ", "々", "日", "本", "語", "한", "ا", "ب", "ע", "ก", "क", "ि",
	"\u0301", "\u0300", "\u20dd", "\u0903", "\u200d", "\ufe0f", "'", "'", "’", "1", "2", "9", "0", "٣",
	"½", "Ⅻ", "²", " ", " ", " ", "  ", "\n", "\r", "\r\n", "\t", "\v", "\f", "\u00a0", "\u0085",
	"\u2028", "\u3000", "\u200b", "\u1680", "!", "?", ".", ",", "/", "//", "-", "_", "(", ")", "{", "}",
	"\"", "\\", "<", ">", "=", "@", "#", "$", "😀", "👍🏽", "👨‍👩‍👧", "🇺🇸", "\u0000", "\x7f", "€", "™",
	"<|endoftext|>", "<|endofprompt|>", "'s", "'S", "'ll", "'LL", "'Re", "'vE", "'M", "'d", "'ſ", "'t",
}

var scripts = []string{
	"The quick brown fox jumps over the lazy dog. I'm sure you're right; it's what we'd've done.",
	"DON'T SHOUT! WE'LL SEE. HE'S HERE, THEY'RE GONE, I'VE GOT IT, YOU'D KNOW.",
	"Ünïcödé façade naïve coöperate résumé Æsir Œuvre ǅemal ǈubljana ǋ",
	"日本語のテキストを分割します。東京は2024年に1,234,567人でした。",
	"中文文本，包括标点符号。北京欢迎你！",
	"한국어 텍스트도 포함합니다. 안녕하세요!",
	"مرحبا بالعالم! هذا نص عربي مع أرقام ١٢٣٤٥ وتشكيل: مُحَمَّد",
	"שלום עולם, זה טקסט בעברית.",
	"नमस्ते दुनिया, यह हिंदी पाठ है। क्षत्रिय",
	"สวัสดีชาวโลก นี่คือข้อความภาษาไทย",
	"Привет, мир! Это русский текст. ЁЛКИ-ПАЛКИ",
	"Γειά σου Κόσμε! ΑΒΓΔ αβγδ",
	"e\u0301e\u0301\u0301 a\u0308 Z\u0351\u0352\u0353\u0354a\u0355\u0356l\u0357g\u0358o\u0359",
	"Emoji: 😀😃😄 👍🏽👍🏿 👨‍👩‍👧‍👦 🏳️‍🌈 🇯🇵🇺🇸 ❤️ ✅ 1️⃣",
	"Numbers: 1 12 123 1234 12345 123456 3.14159 -42 1e10 0x1F 1_000_000 ١٢٣٤ ½ ⅓ Ⅻ ²³",
	"Whitespace:\t\ttabs\n\n\nnewlines\r\n\r\ncrlf   spaces    \u00a0nbsp\u3000ideo\u2028ls\u0085nel  \n  \n end   ",
	"func main() {\n\tfmt.Println(\"hello, world\")\n\tfor i := 0; i < 10; i++ {\n\t\tx[i] = i * 2\n\t}\n}\n",
	"fn main() -> Result<(), Box<dyn Error>> {\n    let v: Vec<u32> = (0..10).map(|x| x * x).collect();\n    println!(\"{v:?}\");\n    Ok(())\n}\n",
	"<html><body class=\"x\"><p>Hello &amp; welcome</p><!-- comment --></body></html>",
	"{\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"hi \\u003c\\u003e\"}]}",
	"SELECT * FROM users WHERE id = 42 AND name LIKE '%o''brien%';",
	"https://example.com/path/to/file?query=1&x=y#frag ////// \\\\\\ ...!!! ???",
	"    indented\n        more\n\t\tmixed \t \n",
	"<|endoftext|> special tokens are plain text <|endofprompt|>",
}

func randomFrom(list []string, n int) string {
	var b strings.Builder
	for range n {
		b.WriteString(list[rng.IntN(len(list))])
	}
	return b.String()
}

func randomRunes(n int) string {
	var b strings.Builder
	for range n {
		var r rune
		switch rng.IntN(6) {
		case 0:
			r = rune(rng.IntN(0x80))
		case 1:
			r = rune(rng.IntN(0x800))
		case 2:
			r = rune(rng.IntN(0x10000))
		case 3:
			r = rune(0x1F000 + rng.IntN(0x1000))
		case 4:
			r = rune(rng.IntN(0x110000))
		default:
			r = rune(0x2E80 + rng.IntN(0x8000))
		}
		if r >= 0xD800 && r <= 0xDFFF {
			r = 'x'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func randomBytes(n int) string {
	b := make([]byte, n)
	for i := range b {
		switch rng.IntN(4) {
		case 0:
			b[i] = byte(0x20 + rng.IntN(0x5f))
		default:
			b[i] = byte(rng.IntN(256))
		}
	}
	return string(b)
}

// Real repository text: Go sources and Markdown docs, cut at random spans.
func repositoryText(root string) []string {
	var files []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".md") {
			files = append(files, path)
		}
		return nil
	})
	sort.Strings(files)
	var out []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil || len(data) == 0 {
			continue
		}
		for range 2 {
			start := rng.IntN(len(data))
			end := min(len(data), start+20+rng.IntN(400))
			out = append(out, string(data[start:end]))
		}
	}
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out[:min(len(out), 900)]
}

func class(r rune) int {
	for i, t := range []*unicode.RangeTable{unicode.Lu, unicode.Ll, unicode.Lt, unicode.Lm, unicode.Lo, unicode.M, unicode.N} {
		if unicode.Is(t, r) {
			return i + 1
		}
	}
	if unicode.IsSpace(r) {
		return 100
	}
	return 0
}

// Every rune where the category or white-space class changes, and the rune
// before it, in letter, number, punctuation and space contexts.
func boundarySamples() []string {
	var runes []rune
	prev := -1
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		if c := class(r); c != prev {
			if r > 0 && (r-1 < 0xD800 || r-1 > 0xDFFF) {
				runes = append(runes, r-1)
			}
			runes = append(runes, r)
			prev = c
		}
	}
	var out []string
	for i := 0; i < len(runes); i += 2 {
		var b strings.Builder
		for _, r := range runes[i:min(i+2, len(runes))] {
			c := string(r)
			b.WriteString("A" + c + "a " + c + c + "1" + c + "!" + c + "'s" + c + "\n" + c + " ")
		}
		out = append(out, b.String())
	}
	for r := rune(0); r < 0x80; r++ {
		c := string(r)
		out = append(out, c, "a"+c+"b", "A"+c+"'ll"+c+c+" "+c+"1"+c+"\n "+c+"!"+c+c+"  ")
	}
	return out
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: gen_o200k_corpus CLODEX_ROOT OUTPUT")
	}
	codec, err := tiktoken.Get(tiktoken.O200kBase)
	if err != nil {
		log.Fatal(err)
	}
	var samples []string
	samples = append(samples, "", " ", "\n", "a", "'", "'s", "ſ", "\u0301", "  a", "\n\n", " \n ", "a\r\n\r\n b")
	samples = append(samples, scripts...)
	// Whitespace-run edge cases, including the regexp2cg first-newline backtrack.
	for _, ws := range []string{" ", "  ", "\t", "\n", "\r", "\r\n", " \n", "\n ", " \n \n ", "\n\t\n", "\u00a0\n\u3000", "\u2028\n", "\u0085\r"} {
		for _, tail := range []string{"", "x", " x", "!", "1", "\u0301", "\n"} {
			samples = append(samples, ws+tail, "a"+ws+tail, "!"+ws+tail)
		}
	}
	for _, s := range scripts {
		samples = append(samples, strings.ToUpper(s), strings.ToLower(s), s+s)
	}
	samples = append(samples, boundarySamples()...)
	samples = append(samples, repositoryText(os.Args[1])...)
	for range 3500 {
		samples = append(samples, randomFrom(alphabet, 1+rng.IntN(40)))
	}
	for range 800 {
		samples = append(samples, randomRunes(1+rng.IntN(30)))
	}
	for range 500 {
		samples = append(samples, randomBytes(1+rng.IntN(40)))
	}
	for range 200 {
		// Long single-class runs exercise BPE merges on big pieces.
		piece := randomFrom([]string{"a", "b", "ab", "x", "1", " ", "!", "日", "é", "😀", "\n"}, 1)
		samples = append(samples, strings.Repeat(piece, 1+rng.IntN(300)))
	}
	for range 200 {
		// Mixed real-world fragments.
		samples = append(samples, randomFrom(alphabet, 1+rng.IntN(4))+scripts[rng.IntN(len(scripts))]+randomRunes(3))
	}

	var buf []byte
	tokens, invalid := 0, 0
	for _, s := range samples {
		ids, _, err := codec.Encode(s)
		if err != nil {
			log.Fatal(err)
		}
		if !utf8.ValidString(s) {
			invalid++
		}
		buf = binary.AppendUvarint(buf, uint64(len(s)))
		buf = append(buf, s...)
		buf = binary.AppendUvarint(buf, uint64(len(ids)))
		for _, id := range ids {
			buf = binary.AppendUvarint(buf, uint64(id))
		}
		tokens += len(ids)
	}
	if err := os.WriteFile(os.Args[2], buf, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "wrote %d samples (%d invalid UTF-8), %d tokens, %d bytes\n", len(samples), invalid, tokens, len(buf))
}
