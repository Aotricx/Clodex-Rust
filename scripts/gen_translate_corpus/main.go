// Command gen_translate_corpus writes testdata/translate/corpus.jsonl: Anthropic
// request bodies (every Go translate test input plus seeded random variations)
// with the exact Codex request bytes, warnings, accounting and stop sequences Go
// Clodex's translate.TranslateRequest produces for them. The Rust translator
// must reproduce every line byte for byte.
//
// It imports Go Clodex's internal packages, so it runs in a temporary
// workspace that also uses the Go checkout (read-only):
//
//	scripts/gen_translate_corpus/run.sh /path/to/Clodex testdata/translate/corpus.jsonl
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"strings"

	"github.com/Aotricx/Clodex/internal/anthropic"
	"github.com/Aotricx/Clodex/internal/catalog"
	"github.com/Aotricx/Clodex/internal/model"
	"github.com/Aotricx/Clodex/internal/translate"
)

var rng = rand.New(rand.NewPCG(0x7a4e, 0x51a7))

type selectionSpec struct {
	Slug                      string   `json:"slug"`
	Effort                    string   `json:"effort"`
	ServiceTier               string   `json:"service_tier"`
	SupportsParallelToolCalls bool     `json:"supports_parallel_tool_calls"`
	UseResponsesLite          bool     `json:"use_responses_lite"`
	InputModalities           []string `json:"input_modalities"`
	MultiAgentReasoningEffort string   `json:"multi_agent_reasoning_effort"`
	SupportedReasoningLevels  []string `json:"supported_reasoning_levels"`
}

type record struct {
	Name           string        `json:"name"`
	Body           string        `json:"body"`
	CountTokens    bool          `json:"count_tokens"`
	Selection      selectionSpec `json:"selection"`
	PromptCacheKey string        `json:"prompt_cache_key"`
	Error          string        `json:"error,omitempty"`
	Wire           string        `json:"wire,omitempty"`
	Warnings       [][2]any      `json:"warnings"`
	Accounting     [3]int        `json:"accounting"`
	StopSequences  []string      `json:"stop_sequences"`
}

func (s selectionSpec) selection() model.Selection {
	levels := make([]catalog.ReasoningLevel, 0, len(s.SupportedReasoningLevels))
	for _, level := range s.SupportedReasoningLevels {
		levels = append(levels, catalog.ReasoningLevel{Effort: level})
	}
	return model.Selection{
		Model: catalog.Model{
			Slug:                      s.Slug,
			SupportsParallelToolCalls: s.SupportsParallelToolCalls,
			UseResponsesLite:          s.UseResponsesLite,
			InputModalities:           s.InputModalities,
			MultiAgentReasoningEffort: s.MultiAgentReasoningEffort,
			SupportedReasoningLevels:  levels,
		},
		Effort:      s.Effort,
		ServiceTier: s.ServiceTier,
	}
}

func normal() selectionSpec {
	return selectionSpec{Slug: "gpt-5.4-mini", Effort: "low", SupportsParallelToolCalls: true}
}

func selections() []selectionSpec {
	lite := normal()
	lite.Slug, lite.UseResponsesLite = "gpt-5.6-sol", true
	liteSerial := lite
	liteSerial.SupportsParallelToolCalls = false
	ultra := lite
	ultra.Effort, ultra.ServiceTier = "ultra", "priority"
	ultraPreferred := normal()
	ultraPreferred.Effort, ultraPreferred.MultiAgentReasoningEffort = "ultra", "xhigh"
	ultraPreferred.SupportedReasoningLevels = []string{"low", "xhigh"}
	noEffort := normal()
	noEffort.Effort = ""
	liteNoEffort := liteSerial
	liteNoEffort.Effort = ""
	audio := normal()
	audio.InputModalities = []string{"text", "image", "audio"}
	persistent := normal()
	persistent.Effort, persistent.SupportsParallelToolCalls = "persistent", false
	return []selectionSpec{normal(), lite, liteSerial, ultra, ultraPreferred, noEffort, liteNoEffort, audio, persistent}
}

// The Go translate test inputs, verbatim.
func goTestBodies() []string {
	signature, _ := translate.EncodeReasoningSignature(translate.ReasoningReplay{ID: "rs_1", EncryptedContent: "encrypted-reasoning"})
	only, _ := translate.EncodeReasoningSignature(translate.ReasoningReplay{ID: "rs_only", EncryptedContent: "opaque-one"})
	redacted, _ := translate.EncodeReasoningSignature(translate.ReasoningReplay{ID: "rs_redacted", EncryptedContent: "opaque-redacted"})
	const schema = `{"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false}`
	const search = `{"type":"search_result","title":"Result title","source":"https://example.com/result","content":[{"type":"text","text":"first snippet"},{"type":"text","text":"second snippet"}]}`
	bodies := []string{
		`{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"x"}],"output_config":{"format":{"type":"json_schema","schema":` + schema + `}},"tools":[{"name":"lookup","strict":true,"input_schema":` + schema + `}]}`,
		`{
		"model":"claude-opus-4-1","max_tokens":4096,
		"system":[{"type":"text","text":"Rule one."},{"type":"text","text":"Rule two."}],
		"messages":[
			{"role":"user","content":[
				{"type":"text","text":"before"},
				{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AQID"}},
				{"type":"tool_result","tool_use_id":"call_0","is_error":true,"content":[
					{"type":"text","text":"bad"},
					{"type":"image","source":{"type":"url","url":"https://example.com/result.webp"}},
					{"type":"text","text":"after"}
				]},
				{"type":"text","text":"continue"}
			]},
			{"role":"assistant","content":[
				{"type":"text","text":"checking"},
				{"type":"thinking","thinking":"I checked.","signature":"` + signature + `"},
				{"type":"tool_use","id":"call_1","name":"lookup","input":{"q":"go"}},
				{"type":"tool_use","id":"call_2","name":"lookup","input":{"q":"rust"}},
				{"type":"text","text":"done"}
			]},
			{"role":"user","content":[
				{"type":"tool_result","tool_use_id":"call_1","content":"Go"},
				{"type":"tool_result","tool_use_id":"call_2","content":[{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"AQID"}}]}
			]}
		],
		"tools":[{"name":"lookup","description":"Look up a language.","input_schema":{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}}]
	}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[
			{"type":"thinking","thinking":"","signature":"` + only + `"},
			{"type":"redacted_thinking","data":"opaque-two"},
			{"type":"redacted_thinking","data":"` + redacted + `"},
			{"type":"thinking","thinking":"visible","signature":"foreign-signature"}
		]}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"disabled"}}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"adaptive","display":"summarized"}}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"enabled","budget_tokens":1024,"display":"omitted"}}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"enabled","budget_tokens":1024,"display":"updates"}}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"enabled","budget_tokens":2048}}`,
		`{"model":"m","max_tokens":1,"thinking":{"type":"enabled","budget_tokens":1024,"future_think":1},"tool_choice":{"type":"auto","future_choice":true},"messages":[{"role":"user","future":1,"content":"x"}]}`,
		`{"model":"m","max_tokens":1,"system":"instructions","messages":[{"role":"user","content":[
			{"type":"image","source":{"type":"url","url":"https://example.com/input.png"}},
			{"type":"tool_result","tool_use_id":"call_1","content":[{"type":"image","source":{"type":"url","url":"https://example.com/result.png"}}]}
		]}],"tools":[{"name":"read","input_schema":{"type":"object"}}],"tool_choice":{"type":"auto","disable_parallel_tool_use":true}}`,
		`{"model":"m","max_tokens":1,"system":[{"type":"text","text":"stable","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"one"}]}`,
		`{"model":"m","max_tokens":1,"system":[{"type":"text","text":"stable","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"one"},{"role":"assistant","content":"two"},{"role":"user","content":"three"}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"title":"notes.pdf","cache_control":{"type":"ephemeral"}}]}]}`,
		`{"model":"m","max_tokens":1,"future_top":true,"system":[{"type":"future_system","value":1}],"messages":[
			{"role":"user","content":[{"type":"future_user","value":2},{"type":"text","text":"go","future_text":true}]},
			{"role":"assistant","content":[{"type":"server_tool_use","id":"s","name":"web_search","input":{"query":"x"}},{"type":"future_assistant","value":3}]}
		],"tools":[{"type":"future_tool_20260101","name":"future"}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_ws_1","name":"web_search","input":{"query":"golang"}}]}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[
			{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"title":"notes.pdf"},
			{"type":"text","text":"summarize"},
			{"type":"document","source":{"type":"url","url":"https://example.com/spec.pdf"}}
		]}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="},"title":"tool.pdf"}]}]}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[` + search + `,{"type":"tool_result","tool_use_id":"call_1","content":[` + search + `]}]}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_ws_1","name":"web_search","input":{"queries":["golang","docs"]}}]}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"go"}],"tools":[{"type":"web_search_20250305","name":"web_search","cache_control":{"type":"ephemeral"}}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"go"}],"tools":[{"type":"web_search_20250305","name":"web_search","external_web_access":"yes","allowed_domains":"example.com","search_content_types":{"text":true}}]}`,
		`{"model":"m","max_tokens":1,"cache_control":{"type":"ephemeral","foo":1},"messages":[{"role":"user","content":[{"type":"text","text":"go","cache_control":{"type":"ephemeral","foo":1}}]}]}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hi"},{"role":"system","content":[{"type":"text","text":"Available agent types: reviewer."}]},{"role":"assistant","content":"ok"}]}`,
		`{"model":"m","max_tokens":1,"system":"instructions","messages":[{"role":"user","content":"go"}],"tools":[{"name":"read_alpha","input_schema":{"type":"object"}},{"name":"read_beta","input_schema":{"type":"object"}}]}`,
		`{"model":"m","max_tokens":1,"system":"instructions","messages":[{"role":"user","content":"go"}],"tools":[{"name":"read_alpha","input_schema":{"type":"object"}},{"name":"read_beta","input_schema":{"type":"object"}}],"tool_choice":{"type":"auto","disable_parallel_tool_use":true}}`,
		`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"go"}]}`,
	}
	for _, block := range []string{
		`{"type":"server_tool_use","id":"s","name":"web_search","input":["not","object"]}`,
		`{"type":"server_tool_use","id":"s","name":"web_search","input":{}}`,
		`{"type":"server_tool_use","id":"s","name":"code_execution","input":{"query":"x"}}`,
	} {
		bodies = append(bodies, `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[`+block+`]}]}`)
	}
	for _, id := range []string{"s", "ws_1", "srvtoolu_ws-1", "srvtoolu_clodex-d3MtMS94"} {
		quoted, _ := json.Marshal(id)
		bodies = append(bodies, `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"server_tool_use","id":`+string(quoted)+`,"name":"web_search","input":{"query":"x"}}]}]}`)
	}
	lookup := `[{"name":"lookup","input_schema":{"type":"object"}}]`
	for _, tc := range [][2]string{
		{`{"type":"auto"}`, lookup},
		{`{"type":"none"}`, lookup},
		{`{"type":"any","disable_parallel_tool_use":true}`, lookup},
		{`{"type":"tool","name":"lookup"}`, lookup},
		{`{"type":"tool","name":"web_search"}`, `[{"type":"web_search_20250305","name":"web_search","allowed_domains":["example.com"],"blocked_domains":["spam.test"],"max_uses":3,"user_location":{"type":"approximate","country":"US"}}]`},
	} {
		bodies = append(bodies, `{"model":"m","max_tokens":123,"messages":[{"role":"user","content":"go"}],"tools":`+tc[1]+`,"tool_choice":`+tc[0]+`,"temperature":0.2,"top_p":0.8,"metadata":{"user_id":"u"},"stop_sequences":["END","STOP"],"future_control":true}`)
	}
	return bodies
}

func pick[T any](values []T) T { return values[rng.IntN(len(values))] }

func q(value string) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

var texts = []string{
	"hello", "", "a <b> & c", "line\nbreak", "tab\tand \"quote\"", "emoji 😀 ünïcödé",
	"\u2028sep\u2029", "back\\slash", "ctl\u0001\u001f", "日本語のテキスト", "  padded  ",
}

func randText() string { return q(pick(texts)) }

func cacheControl() string {
	return pick([]string{
		`{"type":"ephemeral"}`, `{"type":"ephemeral","ttl":"1h"}`, `{"type":"ephemeral","future":1}`,
		`{"type":"ephemeral","a":1,"b":2}`,
	})
}

func maybeCache() string {
	if rng.IntN(4) == 0 {
		return `,"cache_control":` + cacheControl()
	}
	return ""
}

func maybeUnknown() string {
	if rng.IntN(6) == 0 {
		return pick([]string{`,"future":true`, `,"citations":{"enabled":true}`, `,"x":1,"y":null`})
	}
	return ""
}

func blockType(name string) string {
	if rng.IntN(8) == 0 {
		return strings.ToUpper(name[:1]) + name[1:]
	}
	return name
}

func textBlock() string {
	return `{"type":"` + blockType("text") + `","text":` + randText() + maybeCache() + maybeUnknown() + `}`
}

func imageBlock() string {
	source := pick([]string{
		`{"type":"base64","media_type":"image/png","data":"AQID"}`,
		`{"type":"base64","media_type":"image/jpeg","data":"/9j/4A=="}`,
		`{"type":"url","url":"https://example.com/a.png"}`,
		`{"type":"url","url":"HTTP://Example.com/x?y=<z>&w"}`,
		`{"type":"base64","media_type":"image/webp","data":"UklGRg==","future":1}`,
	})
	return `{"type":"` + blockType("image") + `","source":` + source + maybeCache() + maybeUnknown() + `}`
}

func audioBlock() string {
	return `{"type":"audio","source":{"type":"base64","media_type":"` + pick([]string{"audio/wav", "audio/mpeg"}) + `","data":"UklGRg=="}` + maybeCache() + maybeUnknown() + `}`
}

func documentBlock() string {
	source := pick([]string{
		`{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="}`,
		`{"type":"url","url":"https://example.com/spec.pdf"}`,
	})
	title := pick([]string{"", `,"title":"notes.pdf"`, `,"title":"  spaced.pdf \u00a0"`, `,"title":"   "`, `,"title":"r\u00e9sum\u00e9 <1>.pdf"`})
	return `{"type":"document","source":` + source + title + maybeCache() + maybeUnknown() + `}`
}

func searchResultBlock() string {
	content := []string{}
	for range 1 + rng.IntN(3) {
		content = append(content, `{"type":"text","text":`+randText()+maybeCache()+`}`)
	}
	return `{"type":"search_result","title":` + randText() + `,"source":"https://example.com/r","content":[` + strings.Join(content, ",") + `]` + maybeCache() + maybeUnknown() + `}`
}

func toolResultBlock() string {
	var content string
	switch rng.IntN(5) {
	case 0:
		content = ""
	case 1:
		content = `,"content":` + randText()
	case 2:
		content = `,"content":[]`
	default:
		parts := []string{}
		for range 1 + rng.IntN(3) {
			parts = append(parts, pick([]func() string{textBlock, textBlock, imageBlock, documentBlock, searchResultBlock, textBlock})())
		}
		content = `,"content":[` + strings.Join(parts, ",") + `]`
	}
	isError := pick([]string{"", `,"is_error":true`, `,"is_error":false`})
	return `{"type":"tool_result","tool_use_id":"call_` + fmt.Sprint(rng.IntN(5)) + `"` + content + isError + maybeCache() + maybeUnknown() + `}`
}

func unknownBlock() string {
	return pick([]string{`{"type":"future_block","value":1}`, `{"type":"container_upload","file_id":"f"}`})
}

func userBlock() string {
	if rng.IntN(20) == 0 {
		return audioBlock()
	}
	return pick([]func() string{textBlock, textBlock, imageBlock, documentBlock, searchResultBlock, func() string { return toolResultBlock() }, unknownBlock})()
}

func signature() string {
	id := pick([]string{"rs_1", "rs/ü", "r"})
	content := pick([]string{"gAAAA", "opaque+/=", "x:y"})
	sig, _ := translate.EncodeReasoningSignature(translate.ReasoningReplay{ID: id, EncryptedContent: content})
	return pick([]string{sig, sig, "foreign", "clodex:codex:v1:!!!:x", "clodex:codex:v1:cnM:"})
}

var serverToolIDs = []string{
	"s", "ws_1", "srvtoolu_ws_1", "srvtoolu_ws-1", "srvtoolu_clodex-d3MtMS94", "srvtoolu_clodex-d3NfMQ",
	"srvtoolu_clodex-d3MtMS9", "srvtoolu_clodex-", "srvtoolu_", "srvtoolu_wś_١", "srvtoolu_clodex-4pyT",
	"srvtoolu_clodex-d3MtMS94\n", "",
}

func serverToolUse() string {
	input := pick([]string{
		`{"query":"golang"}`, `{"queries":["a","b"]}`, `{"queries":["","b"]}`, `{"query":"","queries":["z"]}`,
		`{"query":null,"queries":["n"]}`, `{"queries":[null,"m"]}`, `{"queries":[1]}`, `{"query":1}`, `null`, `{}`,
		`{"query":"dup","query":"second"}`, `{"queries":null}`, `{"query":"x","extra":true}`,
	})
	name := pick([]string{`"web_search"`, `"web_search"`, `"code_execution"`, `null`})
	return `{"type":"server_tool_use","id":` + q(pick(serverToolIDs)) + `,"name":` + name + `,"input":` + input + maybeUnknown() + `}`
}

func assistantBlock() string {
	return pick([]func() string{
		textBlock, textBlock,
		func() string {
			input := pick([]string{`{"q":"go"}`, `{ "q" : [ 1 , 2 ] ,"r":{} }`, `{}`, `{"html":"<a>&"}`, `{"n":1.50e+3}`})
			return `{"type":"tool_use","id":"call_` + fmt.Sprint(rng.IntN(5)) + `","name":"lookup","input":` + input + maybeCache() + maybeUnknown() + `}`
		},
		func() string {
			return `{"type":"thinking","thinking":` + randText() + `,"signature":` + q(signature()) + maybeUnknown() + `}`
		},
		func() string { return `{"type":"redacted_thinking","data":` + q(signature()) + maybeUnknown() + `}` },
		serverToolUse, serverToolUse, unknownBlock,
	})()
}

func content(block func() string) string {
	if rng.IntN(5) == 0 {
		return randTextNonEmpty()
	}
	parts := []string{}
	for range 1 + rng.IntN(4) {
		parts = append(parts, block())
	}
	return `[` + strings.Join(parts, ",") + `]`
}

func randTextNonEmpty() string {
	for {
		if text := pick(texts); text != "" {
			return q(text)
		}
	}
}

func webSearchTool() string {
	fields := []string{`"type":"` + pick([]string{"web_search_20250305", "web_search_20260209", "web_search"}) + `"`, `"name":"web_search"`}
	for _, option := range []string{
		pick([]string{`"external_web_access":false`, `"external_web_access":true`, `"external_web_access":null`, `"external_web_access":"yes"`}),
		pick([]string{`"allowed_domains":["example.com","b.org"]`, `"allowed_domains":[]`, `"allowed_domains":null`, `"allowed_domains":[null]`, `"allowed_domains":"x"`, `"allowed_domains":[1]`}),
		pick([]string{`"search_content_types":["text"]`, `"search_content_types":[]`, `"search_content_types":null`, `"search_content_types":{"text":true}`}),
		pick([]string{`"max_uses":3`, `"blocked_domains":["x"]`, `"user_location":{"type":"approximate"}`}),
		`"cache_control":` + cacheControl(),
		`"name":"web_search"`,
	} {
		if rng.IntN(3) == 0 {
			fields = append(fields, option)
		}
	}
	rng.Shuffle(len(fields), func(i, j int) { fields[i], fields[j] = fields[j], fields[i] })
	return `{` + strings.Join(fields, ",") + `}`
}

func tool() string {
	switch rng.IntN(5) {
	case 0:
		return webSearchTool()
	case 1:
		return `{"type":"future_tool_20260101","name":"future"}`
	default:
		strict := pick([]string{"", `,"strict":true`, `,"strict":false`})
		description := pick([]string{"", `,"description":` + randText()})
		schema := pick([]string{`{"type":"object"}`, `{ "type" : "object", "properties" : { "q" : { "type":"string" } } }`, `{"type":"object","description":"<html> & co"}`})
		kind := pick([]string{"", `"type":"custom",`})
		return `{` + kind + `"name":"` + pick([]string{"lookup", "read", "web_search"}) + `"` + description + strict + `,"input_schema":` + schema + maybeCache() + maybeUnknown() + `}`
	}
}

func randomBody() string {
	fields := []string{`"model":"claude-test"`}
	if rng.IntN(4) != 0 {
		fields = append(fields, `"max_tokens":`+pick([]string{"1", "4096", "0"}))
	} else {
		fields = append(fields, `"max_tokens":1`)
	}
	if rng.IntN(2) == 0 {
		if rng.IntN(3) == 0 {
			fields = append(fields, `"system":`+randTextNonEmpty())
		} else {
			parts := []string{}
			for range 1 + rng.IntN(3) {
				parts = append(parts, textBlock())
			}
			fields = append(fields, `"system":[`+strings.Join(parts, ",")+`]`)
		}
	}
	messages := []string{}
	for i := range 1 + rng.IntN(5) {
		switch {
		case rng.IntN(10) == 0:
			messages = append(messages, `{"role":"system","content":[`+textBlock()+`]}`)
		case i%2 == 0:
			messages = append(messages, `{"role":"user","content":`+content(userBlock)+maybeUnknown()+`}`)
		default:
			messages = append(messages, `{"role":"assistant","content":`+content(assistantBlock)+maybeUnknown()+`}`)
		}
	}
	fields = append(fields, `"messages":[`+strings.Join(messages, ",")+`]`)
	if rng.IntN(2) == 0 {
		tools := []string{}
		for range rng.IntN(4) {
			tools = append(tools, tool())
		}
		fields = append(fields, `"tools":[`+strings.Join(tools, ",")+`]`)
	}
	if rng.IntN(2) == 0 {
		fields = append(fields, `"tool_choice":`+pick([]string{
			`{"type":"auto"}`, `{"type":"none"}`, `{"type":"any"}`, `{"type":"tool","name":"lookup"}`,
			`{"type":"tool","name":"web_search"}`, `{"type":"auto","disable_parallel_tool_use":true}`,
			`{"type":"any","disable_parallel_tool_use":false}`, `{"type":"auto","future":1}`,
		}))
	}
	if rng.IntN(3) == 0 {
		fields = append(fields, `"thinking":`+pick([]string{
			`{"type":"enabled","budget_tokens":1024}`, `{"type":"disabled"}`, `{"type":"adaptive"}`,
			`{"type":"enabled","budget_tokens":1024,"display":"omitted"}`, `{"type":"adaptive","display":"summarized","x":1}`,
		}))
	}
	if rng.IntN(4) == 0 {
		fields = append(fields, `"output_config":`+pick([]string{
			`{"effort":"high"}`, `{"format":{"type":"json_schema","schema":{"type":"object"}}}`,
			`{"effort":"low","format":{"type":"json_schema","schema":{ "type" : "object" },"extra":1},"future":2}`,
		}))
	}
	for _, optional := range []string{
		`"temperature":0.5`, `"top_p":1`, `"metadata":{"user_id":"u"}`, `"stop_sequences":["END"]`,
		`"stop_sequences":[]`, `"cache_control":` + cacheControl(), `"future_control":true`, `"stream":true`,
	} {
		if rng.IntN(6) == 0 {
			fields = append(fields, optional)
		}
	}
	rng.Shuffle(len(fields)-1, func(i, j int) { fields[i+1], fields[j+1] = fields[j+1], fields[i+1] })
	return `{` + strings.Join(fields, ",") + `}`
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: gen_translate_corpus OUTPUT")
	}
	file, err := os.Create(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	out := bufio.NewWriter(file)
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	written := 0
	emit := func(name, body string, countTokens bool, spec selectionSpec, cacheKey string) {
		var req *anthropic.MessageRequest
		var err error
		if countTokens {
			req, err = anthropic.DecodeCountTokensRequest(strings.NewReader(body))
		} else {
			req, err = anthropic.DecodeRequest(strings.NewReader(body))
		}
		if err != nil {
			return
		}
		rec := record{Name: name, Body: body, CountTokens: countTokens, Selection: spec, PromptCacheKey: cacheKey, Warnings: [][2]any{}}
		result, err := translate.TranslateRequest(req, spec.selection(), translate.Options{PromptCacheKey: cacheKey})
		if err != nil {
			rec.Error = err.Error()
		} else {
			wire, err := json.Marshal(result.Request)
			if err != nil {
				log.Fatal(err)
			}
			rec.Wire = string(wire)
			for _, warning := range result.Warnings {
				rec.Warnings = append(rec.Warnings, [2]any{warning.Kind, warning.Count})
			}
			rec.Accounting = [3]int{result.Accounting.Source, result.Accounting.Mapped, result.Accounting.Warned}
			rec.StopSequences = result.StopSequences
		}
		if err := encoder.Encode(rec); err != nil {
			log.Fatal(err)
		}
		written++
	}
	for i, body := range goTestBodies() {
		for j, spec := range selections() {
			emit(fmt.Sprintf("go-test-%d-sel-%d", i, j), body, false, spec, "")
		}
		emit(fmt.Sprintf("go-test-%d-key", i), body, false, normal(), "thread-1")
		emit(fmt.Sprintf("go-test-%d-count", i), body, true, normal(), "")
	}
	emit("count-tokens-empty-tools", `{"model":"m","messages":[{"role":"user","content":"count me"}],"tools":[]}`, true, normal(), "")
	emit("empty-slug", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}]}`, false, selectionSpec{}, "")
	all := selections()
	for i := 0; written < 800 && i < 20000; i++ {
		body := randomBody()
		cacheKey := ""
		if rng.IntN(10) == 0 {
			cacheKey = "thread-random"
		}
		emit(fmt.Sprintf("random-%d", i), body, rng.IntN(10) == 0, pick(all), cacheKey)
	}
	if err := out.Flush(); err != nil {
		log.Fatal(err)
	}
	if err := file.Close(); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "wrote %d records\n", written)
}
