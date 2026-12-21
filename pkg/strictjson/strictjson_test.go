package strictjson

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

type inner struct {
	Host string `json:"host"`
}

type base struct {
	Shared int `json:"shared"`
}

type doc struct {
	base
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
