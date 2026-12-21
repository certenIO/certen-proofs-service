package strictjson

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

type inner struct {
	Host string `json:"host"`
}

type doc struct {
	Shared int                            `json:"shared"`
	Two    [2]int                         `json:"two"`
	Units  map[uint64]int                 `json:"units"`
	Name   string                         `json:"name"`
	In     *inner                         `json:"in"`
	List   []inner                        `json:"list"`
	Chains map[int64]inner                `json:"chains"`
	Salts  map[common.Address]common.Hash `json:"salts"`
	Raw    json.RawMessage                `json:"raw"`
	Any    interface{}                    `json:"any"`
	Bare   string
	hidden string
	Not    string `json:"-"`
}

func TestExactDocumentIsRead(t *testing.T) {
	var d doc
	err := Unmarshal([]byte(` {"name":"a","shared":3,"in":{"host":"b"},"list":[{"host":"c"},{"host":"d"}],"chains":{"1":{"host":"e"},"10":{"host":"f"}},
		"salts":{"0x00000000000000000000000000000000000000ab":"0x0000000000000000000000000000000000000000000000000000000000000001"},
		"raw":{"Free":1,"free":2},"any":{"X":[1,{"x":2}]},"Bare":"g"} `), &d)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "a" || d.Shared != 3 || d.In.Host != "b" || len(d.List) != 2 || d.Chains[10].Host != "f" || len(d.Salts) != 1 || d.Bare != "g" || string(d.Raw) != `{"Free":1,"free":2}` {
		t.Fatalf("%+v", d)
	}
}

func TestNullAndAbsentMembersAreRead(t *testing.T) {
	d := doc{Name: "kept"}
	if err := Unmarshal([]byte(`{"in":null,"list":null,"chains":null}`), &d); err != nil || d.Name != "kept" || d.In != nil {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestWhatDoesNotSayWhatItSeemsToSayIsRefused(t *testing.T) {
	for doct, want := range map[string]string{
		`{"Name":"a"}`:                                    `"Name", which is not the exact name`,
		`{"name":"a","NAME":"b"}`:                         `"NAME", which is not the exact name`,
		`{"name":"a","name":"b"}`:                         `"name" twice`,
		`{"two":[1,2,3]}`:                                 `the document.two has 3 elements, not 2`,
		`{"two":[1]}`:                                     `the document.two has 1 elements, not 2`,
		`{"units":{"1":1,"01":2}}`:                        `"01" twice`,
		`{"SHARED":3}`:                                    `"SHARED", which is not the exact name`,
		`{"in":{"Host":"b"}}`:                             `the document.in has "Host"`,
		`{"in":{"host":"b","host":"c"}}`:                  `the document.in has "host" twice`,
		`{"list":[{"host":"c"},{"HOST":"d"}]}`:            `the document.list[1] has "HOST"`,
		`{"chains":{"1":{"Host":"e"}}}`:                   `the document.chains.1 has "Host"`,
		`{"chains":{"1":{"host":"e"},"1":{"host":"f"}}}`:  `"1" twice`,
		`{"chains":{"1":{"host":"e"},"01":{"host":"f"}}}`: `"01" twice`,
		`{"raw":{"a":1,"a":2}}`:                           `"a" twice`,
		`{"any":[{"a":1,"a":2}]}`:                         `"a" twice`,
		`{"bare":"g"}`:                                    `"bare", which is not the exact name`,
		`{"hidden":"g"}`:                                  `"hidden", which is not the exact name`,
		`{"Not":"g"}`:                                     `"Not", which is not the exact name`,
		`{"-":"g"}`:                                       `"-", which is not the exact name`,
		`{"other":1}`:                                     `"other", which is not the exact name`,
		`{"name":"a"} {"name":"b"}`:                       `something follows`,
		`{"name":"a"} x`:                                  `something follows`,
		`{"name":"a"`:                                     `unexpected EOF`,
		``:                                                `unexpected EOF`,
		`{"name":3}`:                                      `cannot unmarshal number`,
		`{"na\u006de":"a","name":"b"}`:                    `"name" twice`,
		`{"salts":{"0x00000000000000000000000000000000000000ab":"0x0000000000000000000000000000000000000000000000000000000000000001","0x00000000000000000000000000000000000000AB":"0x0000000000000000000000000000000000000000000000000000000000000002"}}`: `twice`,
	} {
		var d doc
		if err := Unmarshal([]byte(doct), &d); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %s", doct, err, want)
		}
	}
}

func TestTheTargetIsAPointer(t *testing.T) {
	for _, v := range []interface{}{nil, doc{}} {
		if err := Unmarshal([]byte(`{}`), v); err == nil {
			t.Errorf("%T was taken", v)
		}
	}
}

func TestDecodeReadsAll(t *testing.T) {
	var d doc
	if err := Decode(strings.NewReader(`{"name":"a"}`), &d); err != nil || d.Name != "a" {
		t.Fatalf("%+v %v", d, err)
	}
	if err := Decode(strings.NewReader(`{"name":"a"}{}`), &d); err == nil {
		t.Fatal("two documents were read as one")
	}
}

type embeds struct {
	inner
	Host string `json:"host"`
}

func TestATypeThatIsNotPlainIsRefused(t *testing.T) {
	number := reflect.TypeOf(0)
	twice := reflect.New(reflect.StructOf([]reflect.StructField{{Name: "A", Type: number, Tag: `json:"x"`}, {Name: "B", Type: number, Tag: `json:"x"`}})).Interface()
	for _, v := range []interface{}{&embeds{}, twice} {
		if err := Unmarshal([]byte(`{"host":"a"}`), v); err == nil || !strings.Contains(err.Error(), "strictjson: ") {
			t.Errorf("%T: %v", v, err)
		}
	}
}

// own reads its object by itself: its names are its own affair, but no name stands in it twice.
type own struct{ got string }

func (o *own) UnmarshalJSON(b []byte) error { o.got = string(b); return nil }

func TestATypeThatReadsItselfKeepsItsNames(t *testing.T) {
	var v struct {
		O own `json:"o"`
	}
	if err := Unmarshal([]byte(`{"o":{"Any":1,"any":2}}`), &v); err != nil || v.O.got != `{"Any":1,"any":2}` {
		t.Fatalf("%+v %v", v, err)
	}
	if err := Unmarshal([]byte(`{"o":{"any":1,"any":2}}`), &v); err == nil {
		t.Fatal("a name twice was taken")
	}
}

func TestABodyThatBreaksOffIsNotADocument(t *testing.T) {
	var d doc
	r := io.MultiReader(strings.NewReader(`{"name":"a"}`), iotest.ErrReader(errors.New("cut")))
	if err := Decode(r, &d); err == nil || err.Error() != "cut" {
		t.Fatalf("%+v %v", d, err)
	}
}

// What a hostile document of the size the gate's door takes may cost: memory of the order of the document, whatever its shape.
func TestAHostileDocumentCostsLittle(t *testing.T) {
	const size = 4 << 20
	for name, doct := range map[string]string{
		"deep arrays":     strings.Repeat("[", size),
		"deep objects":    strings.Repeat(`{"any":`, size/7),
		"deep in any":     `{"any":` + strings.Repeat("[", size),
		"a long name":     `{"any":{"` + strings.Repeat("a", size/2) + `":[` + strings.Repeat("1,", size/4) + `1]}}`,
		"long names deep": `{"any":` + strings.Repeat(`{"`+strings.Repeat("a", size/64)+`":`, 40),
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		var d doc
		err := Unmarshal([]byte(doct), &d)
		runtime.ReadMemStats(&after)
		if (err == nil) != (name == "a long name") {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && len(err.Error()) > 8000 {
			t.Errorf("%s: an error of %d bytes", name, len(err.Error()))
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 400<<20 {
			t.Errorf("%s: %d MiB allocated", name, used>>20)
		} else {
			t.Logf("%s: %d MiB, %s", name, used>>20, time.Since(start).Round(time.Millisecond))
		}
	}
}

func TestTheDepthThatIsTaken(t *testing.T) {
	nest := func(n int) []byte { return []byte(`{"any":` + strings.Repeat("[", n) + strings.Repeat("]", n) + `}`) }
	var d doc
	if err := Unmarshal(nest(MaxDepth-1), &d); err != nil {
		t.Fatal(err)
	}
	if err := Unmarshal(nest(MaxDepth), &d); err == nil || !strings.Contains(err.Error(), "deeper than 32") {
		t.Fatal(err)
	}
}
