package rules

import (
	"strings"
	"unicode"
)

// mcpConfig is an MCP configuration file read as data. Nothing in it is
// ever run, resolved or contacted: rules only look at what it says.
type mcpConfig struct {
	root    *jsonValue
	err     *jsonError // set when the file is not valid JSON
	servers []mcpServer
}

// mcpServer is one entry under "mcpServers" (Claude Code, Cursor) or
// "servers" (VS Code).
type mcpServer struct {
	name string
	def  *jsonValue // always an object
}

func parseMCP(text string) *mcpConfig {
	cfg := &mcpConfig{}
	root, err := parseJSON(text)
	if err != nil {
		cfg.err = err.(*jsonError)
		return cfg
	}
	cfg.root = root
	for _, key := range []string{"mcpServers", "servers"} {
		for _, m := range membersOf(root.get(key)) {
			if m.value.kind == jsonObject {
				cfg.servers = append(cfg.servers, mcpServer{name: m.key, def: m.value})
			}
		}
	}
	return cfg
}

// membersOf returns every member of an object, duplicates included, so a
// rule checks each definition rather than only the one a client would use.
func membersOf(v *jsonValue) []jsonMember {
	if v == nil || v.kind != jsonObject {
		return nil
	}
	return v.members
}

// cmdWord is one word of the command line a server is started with.
type cmdWord struct {
	text string     // the word itself
	rest string     // this word and the rest of the JSON string it came from
	node *jsonValue // the JSON string, for reporting a position
}

// commandLine returns "command" followed by "args". Some configurations
// put a whole command line in "command", so it is split on spaces. Quotes
// are not interpreted; rules only need the words, not exact shell parsing.
func (s mcpServer) commandLine() []cmdWord {
	var words []cmdWord
	if node := s.def.get("command"); node != nil {
		cmd, _ := node.stringValue()
		start := -1
		for i, r := range cmd + " " {
			switch {
			case unicode.IsSpace(r) && start >= 0:
				words = append(words, cmdWord{text: cmd[start:i], rest: cmd[start:], node: node})
				start = -1
			case !unicode.IsSpace(r) && start < 0:
				start = i
			}
		}
	}
	if args := s.def.get("args"); args != nil && args.kind == jsonArray {
		for _, item := range args.items {
			if text, ok := item.stringValue(); ok {
				words = append(words, cmdWord{text: text, rest: text, node: item})
			}
		}
	}
	return words
}

// programName normalizes an executable path to a bare lowercase name:
// "/usr/bin/python3.12" and "C:\Python\python.exe" both become "python".
func programName(word string) string {
	name := strings.ToLower(word)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSuffix(name, ".exe")
	return strings.TrimRight(name, "0123456789.")
}

// findProgram returns the program a command line runs and its index,
// looking through "env [VAR=value ...] program". It returns -1 when the
// command line is empty.
func findProgram(words []cmdWord) (string, int) {
	if len(words) == 0 {
		return "", -1
	}
	if name := programName(words[0].text); name != "env" {
		return name, 0
	}
	for i := 1; i < len(words); i++ {
		w := words[i].text
		if strings.HasPrefix(w, "-") || strings.Contains(w, "=") {
			continue // an option or VAR=value assignment for env
		}
		return programName(w), i
	}
	return "", -1
}

// matchAt returns a Match covering a JSON value.
func matchAt(v *jsonValue) Match {
	return Match{Offset: v.start, Length: v.end - v.start}
}

// walkJSON calls fn for every value in the tree, depth first.
func walkJSON(v *jsonValue, fn func(*jsonValue)) {
	if v == nil {
		return
	}
	fn(v)
	for _, m := range v.members {
		walkJSON(m.value, fn)
	}
	for _, item := range v.items {
		walkJSON(item, fn)
	}
}
