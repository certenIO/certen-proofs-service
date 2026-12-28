package zkev

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io/fs"
	"reflect"
	"sort"
	"sync"
	"testing"
	"testing/fstest"
)

var roomVectors = sync.OnceValues(func() ([]VectorResult, error) {
	folder, err := roomFolder()
	if err != nil {
		return nil, err
	}
	return RunVectors(folder, nil)
})

// roomFolder is the archive of the vectors, unpacked once.
var roomFolder = sync.OnceValues(func() (fs.FS, error) { return unpack("testdata/vectors.zip") })

func unpack(name string) (fs.FS, error) {
	z, err := zip.OpenReader(name)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	out := fstest.MapFS{}
	for _, f := range z.File {
		b, err := fs.ReadFile(z, f.Name)
		if err != nil {
			return nil, err
		}
		out[f.Name] = &fstest.MapFile{Data: b}
	}
	return out, nil
}

// tree gives a value as encoding/json reads it, for comparison.
func tree(v any) (out any) {
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		return err
	}
	return out
}

// differences says what a result has other than its vector: verdict, reason, and each field of the answer that is given.
func differences(r VectorResult) (out []string) {
	if !r.Agrees() {
		return []string{r.Difference()}
	}
	if r.answer == nil {
		return nil
	}
	got := tree(r.answer).(map[string]any)
	got["kernelCall"], got["missing"] = tree(r.KernelCall), tree(r.Missing)
	got["headline"] = r.answer.Summary[0]
	for k, want := range r.want {
		if k == "notShown" {
			// The spec (8) wants authority_not_given on every file without an addition authority. The vectors of the room,
			// which leave authority out, leave the name out too (FINDINGS.md 1). It has to be there, and nothing else more.
			want = withName(want.([]any), "authority_not_given")
		}
		if !reflect.DeepEqual(got[k], want) {
			out = append(out, fmt.Sprintf("%s: got %v, want %v", k, got[k], want))
		}
	}
	return out
}

// TestVectors runs every vector of the room: verdict and reason, and each field of the answer that the vector gives.
func TestVectors(t *testing.T) {
	results, err := roomVectors()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, r := range results {
		counts[r.Class]++
		t.Run(r.Name, func(t *testing.T) {
			for _, d := range differences(r) {
				t.Error(d)
			}
		})
	}
	want := map[string]int{"file": 1079, "pair": 92, "steps": 89, "ends": 60}
	if !reflect.DeepEqual(counts, want) {
		t.Errorf("the vectors that ran are %v, want %v", counts, want)
	}
}

// TestVectorFiles compares each file of the archive with its hash on the day when it was taken from the room. For the bases
// and the release lists these are also the hashes of the manifest of the room.
func TestVectorFiles(t *testing.T) {
	folder, err := roomFolder()
	if err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(folder, "SHA256.json")
	if err != nil {
		t.Fatal(err)
	}
	var files map[string]string
	if err := json.Unmarshal(data, &files); err != nil {
		t.Fatal(err)
	}
	if len(files) < 5 {
		t.Fatalf("the list names %d files", len(files))
	}
	for name, want := range files {
		b, err := fs.ReadFile(folder, name)
		if err != nil {
			t.Error(err)
			continue
		}
		if h := sha(b); hexOf(h[:]) != want {
			t.Errorf("%s has the hash %x, want %s", name, h, want)
		}
	}
	l, err := EmbeddedReleaseList()
	if err != nil || l.SHA256() != "0xb29dbaa7a639ef7f9733745b00841203504714be7a5969751385a5ee9791123e" {
		t.Errorf("the built-in release list is not the one of the vectors (%v)", err)
	}
}

func withName(names []any, name string) []any {
	all := append([]any{name}, names...)
	sort.Slice(all, func(i, j int) bool { return all[i].(string) < all[j].(string) })
	return all
}
