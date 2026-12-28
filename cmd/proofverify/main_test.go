package main

import (
	"archive/zip"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const room = "../../pkg/zkev/testdata/vectors.zip"

func fromRoom(t *testing.T, name string) []byte {
	t.Helper()
	z, err := zip.OpenReader(room)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	f, err := z.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func put(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

type trusted struct{ ChainID, Hash string }

func TestCommand(t *testing.T) {
	dir := t.TempDir()
	var vectors []struct {
		Name          string
		TrustedBlocks []trusted
	}
	if err := json.Unmarshal(fromRoom(t, "core-vectors.json"), &vectors); err != nil {
		t.Fatal(err)
	}
	blocks := func(name string) (args []string) {
		for _, v := range vectors {
			if v.Name == name {
				for _, b := range v.TrustedBlocks {
					args = append(args, "--trusted-block", b.ChainID+":"+b.Hash)
				}
			}
		}
		if args == nil {
			t.Fatal("no vector " + name)
		}
		return args
	}
	releases := put(t, dir, "releases.json", fromRoom(t, "release-lists/test-only-two-releases.json"))
	const ran, unproven = "executed-wrapped-cfdc0555", "not-executed-window-not-proven-cfdc0555"
	file := put(t, dir, "ran.json", fromRoom(t, "bases/"+ran+".json"))
	other := put(t, dir, "unproven.json", fromRoom(t, "bases/"+unproven+".json"))
	tx := "0xcfdc0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
	zero := "0x" + strings.Repeat("0", 64)
	good := append([]string{file, "--release-list", releases}, blocks(ran)...)
	with := func(more ...string) []string { return append(append([]string{}, good...), more...) }
	for _, c := range []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"verified", good, 0, "VERIFIED"},
		{"json", with("--json"), 0, `{"verdict":"verified","reason":null,`},
		{"payment", with("--payment", strings.ToUpper(tx[2:3])+tx[3:]), 3, ""},
		{"payment-is-it", with("--payment", tx), 0, "VERIFIED"},
		{"payment-another", with("--payment", zero), 3, ""},
		{"options-first", append(append([]string{}, good[1:]...), file), 0, "VERIFIED"},
		{"proven", with("--require", "proven"), 0, "VERIFIED"},
		{"finality", with("--require=finality:2"), 2, "UNVERIFIABLE (finality_level)"},
		{"unknown-word", with("--require", "signed"), 3, ""},
		{"no-blocks", good[:3], 2, "UNVERIFIABLE (block_authentication)"},
		{"built-in-list", []string{file}, 1, "REFUSED (release_unknown)"},
		{"not-proven", append([]string{other, "--release-list", releases}, blocks(unproven)...), 4, "NOT SHOWN: that anyone signed"},
		{"slot", with("--expect-slot", "0x"+strings.Repeat("1", 40)+":"+zero+":"+zero), 5, "not_shown, not_given"},
		{"slot-form", with("--expect-slot", "0x11"), 3, ""},
		{"block-form", with("--trusted-block", zero), 3, ""},
		{"no-such-file", []string{filepath.Join(dir, "none")}, 3, ""},
		{"no-file", nil, 3, ""},
		{"two-files", []string{file, other}, 3, ""},
		{"unknown-option", []string{file, "--insecure"}, 3, ""},
		{"list-is-none", []string{file, "--release-list", file}, 3, ""},
		{"no-segment-file", with("--segment", filepath.Join(dir, "none")), 3, ""},
		{"segment-that-nobody-names", with("--segment", file), 0, "VERIFIED"},
		{"vectors-without-out", []string{"--vectors", dir}, 3, ""},
		{"payment-empty", with("--payment", ""), 3, ""},
		{"payment-empty-with-equals", with("--payment="), 3, ""},
		{"payment-twice", with("--payment", zero, "--payment", tx), 3, ""},
		{"release-list-empty", append([]string{file, "--release-list", ""}, blocks(ran)...), 3, ""},
		{"require-empty", with("--require", ""), 3, ""},
		{"trusted-block-empty", with("--trusted-block", ""), 3, ""},
		{"expect-slot-empty", with("--expect-slot", ""), 3, ""},
		{"segment-empty", with("--segment", ""), 3, ""},
		{"json-empty", with("--json="), 3, ""},
		{"vectors-empty", with("--vectors", ""), 3, ""},
		{"out-empty", with("--out", ""), 3, ""},
		{"file-empty", []string{""}, 3, ""},
	} {
		var out, errs bytes.Buffer
		code := run(c.args, strings.NewReader(""), &out, &errs)
		if code != c.code || !strings.Contains(out.String(), c.out) {
			t.Errorf("%s: exit %d, want %d: %s %s", c.name, code, c.code, out.String(), errs.String())
		}
		if (code == 3) != (out.Len() == 0) || (code == 3) != (errs.Len() > 0) {
			t.Errorf("%s: exit %d, and it wrote %q and %q", c.name, code, out.String(), errs.String())
		}
	}
	// The first line says no more than the exit code, and exits 4 and 5 use the words of the command in TypeScript.
	const unlisted = "executed-verifier-not-in-release-synthetic"
	slot := with("--expect-slot", "0x"+strings.Repeat("1", 40)+":"+zero+":"+zero)
	for _, c := range []struct {
		args []string
		code int
		line string
	}{
		{good, 0, "VERIFIED"},
		{append([]string{other, "--release-list", releases}, blocks(unproven)...), 4, "OUTCOME VERIFIED, INTENT NOT SHOWN"},
		{append([]string{put(t, dir, "unlisted.json", fromRoom(t, "bases/"+unlisted+".json")), "--release-list", releases}, blocks(unlisted)...), 4,
			"OUTCOME VERIFIED, INTENT NOT SHOWN"},
		{slot, 5, "OUTCOME VERIFIED, BUT NOT THE STATE THAT YOU EXPECT"},
	} {
		var out, errs bytes.Buffer
		code := run(c.args, nil, &out, &errs)
		line, rest, _ := strings.Cut(out.String(), "\n")
		if code != c.code || line != c.line || (c.code != 0 && strings.Contains(out.String(), "Every check passed")) {
			t.Errorf("exit %d, want %d: %q %.200s", code, c.code, line, rest)
		}
		if !strings.Contains(rest, "Not known: whether this outcome was corrected later.") {
			t.Errorf("exit %d: nothing is said of a later correction", code)
		}
		if strings.Contains(rest, "verified     groth16") != (strings.Contains(rest, "both proofs of the intent hold")) {
			t.Errorf("exit %d: a proof is listed that was not checked here", code)
		}
		out.Reset()
		if run(append(c.args[:len(c.args):len(c.args)], "--json"), nil, &out, &errs); c.code != 0 && strings.Contains(out.String(), "Every check passed") {
			t.Errorf("exit %d: the detail of the answer says that every check passed", code)
		}
	}
	var out, errs bytes.Buffer
	if code := run(append([]string{"-"}, good[1:]...), bytes.NewReader(fromRoom(t, "bases/"+ran+".json")), &out, &errs); code != 0 {
		t.Errorf("from the standard input: exit %d %s", code, errs.String())
	}
}

// TestSegmentFile hands a segment over beside the file. The answer is the one that the file has with the segment inside.
func TestSegmentFile(t *testing.T) {
	dir := t.TempDir()
	var vectors []struct{ Name, Raw, ReleaseList string }
	if err := json.Unmarshal(fromRoom(t, "core-vectors.json"), &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		if v.Name != "executed-cfdc0555/segment-steps-do-not-join" {
			continue
		}
		at := strings.LastIndex(v.Raw, `"segments":["0x`)
		if at < 0 {
			t.Fatal("the vector has no segment")
		}
		head := v.Raw[:at]
		segment, rest, _ := strings.Cut(v.Raw[at+len(`"segments":["0x`):], `"`)
		if rest != "]}" {
			t.Fatal("the vector has another shape")
		}
		b, err := hex.DecodeString(segment)
		if err != nil {
			t.Fatal(err)
		}
		list := put(t, dir, "list.json", fromRoom(t, "release-lists/"+v.ReleaseList+".json"))
		inside := put(t, dir, "inside.json", []byte(v.Raw))
		bare := put(t, dir, "bare.json", []byte(head+`"segments":[]}`))
		for _, c := range []struct {
			args []string
			code int
			out  string
		}{
			{[]string{inside, "--release-list", list}, 1, "step_chain_gap"},
			{[]string{bare, "--release-list", list}, 2, "segment_missing"},
			{[]string{bare, "--release-list", list, "--segment", put(t, dir, "segment", b)}, 1, "step_chain_gap"},
		} {
			var out, errs bytes.Buffer
			if code := run(c.args, nil, &out, &errs); code != c.code || !strings.Contains(out.String(), c.out) {
				t.Errorf("%v: exit %d %s %s", c.args, code, out.String(), errs.String())
			}
		}
		return
	}
	t.Error("the room has no such vector")
}

func TestVectorMode(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "ends-vectors.json", fromRoom(t, "ends-vectors.json"))
	out := filepath.Join(dir, "results.jsonl")
	var text, errs bytes.Buffer
	if code := run([]string{"--vectors", dir, "--out", out}, nil, &text, &errs); code != 0 || !strings.Contains(text.String(), "60 vectors, 60 with") {
		t.Fatalf("exit %d %s %s", code, text.String(), errs.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(b, []byte("\n")); n != 60 {
		t.Errorf("%d lines", n)
	}
	// A vector that cannot be read, and one with another verdict.
	put(t, dir, "ends-vectors.json", []byte(`[{"name":"a","block":[1,"a","",1,0],"expect":{"verdict":"unverifiable","reason":null}},{"name":7}]`))
	text.Reset()
	if code := run([]string{"--vectors", dir, "--out", out}, nil, &text, &errs); code != 1 || !strings.Contains(text.String(), "2 vectors, 0 with") {
		t.Errorf("exit %d %s", code, text.String())
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { panic("a fault made for this test") }

// TestFault: a fault inside is no answer. It never has the code of an answer (ZKEV1.md 8).
func TestFault(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{"-"}, brokenReader{}, &out, &errs); code != 3 || out.Len() != 0 || !strings.Contains(errs.String(), "a fault in this program") {
		t.Errorf("exit %d %q %q", code, out.String(), errs.String())
	}
}

// TestVectorsNeedVectors: a run over nothing is no success, and no option is passed over.
func TestVectorsNeedVectors(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "results.jsonl")
	try := func(name string, args ...string) {
		t.Helper()
		var text, errs bytes.Buffer
		if code := run(append([]string{"--vectors", dir, "--out", out}, args...), nil, &text, &errs); code != 3 || text.Len() != 0 {
			t.Errorf("%s: exit %d %s", name, code, text.String())
		}
	}
	try("no list")
	put(t, dir, "a-vectors.json", []byte("[]"))
	try("an empty list")
	put(t, dir, "b-vectors.json", []byte("null"))
	try("null")
	put(t, dir, "ends-vectors.json", fromRoom(t, "ends-vectors.json"))
	zero := "0x" + strings.Repeat("0", 64)
	for _, more := range [][]string{{"--payment", zero}, {"--require", "proven"}, {"--json"}, {"--json=false"}, {"--trusted-block", "1:" + zero},
		{"--release-list", "x"}, {"--segment", "x"}, {"--expect-slot", "x"}, {"file"}} {
		try(more[0], more...)
	}
}
