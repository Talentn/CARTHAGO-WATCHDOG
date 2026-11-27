package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestSDKBuilds(t *testing.T) {
	sq, err := OpenSQLite(filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()
	for name, st := range map[string]SDKStore{"sqlite": sq, "memory": NewMemory()} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			t0 := time.UnixMilli(1_800_000_000_000)
			a := &SDKBuild{TenantID: "t1", CodeID: "aa", Name: "1.0", AddedBy: "ada", AddedAt: t0, Code: []byte{1, 2, 3}}
			if err := st.PutSDKBuild(ctx, a); err != nil {
				t.Fatal(err)
			}
			if err := st.PutSDKBuild(ctx, a); !errors.Is(err, ErrDuplicate) {
				t.Fatalf("the same build twice: %v", err)
			}
			if err := st.PutSDKBuild(ctx, &SDKBuild{TenantID: "t1", CodeID: "bb", Name: "1.1", AddedBy: "ada", AddedAt: t0.Add(time.Hour), Code: []byte{4}}); err != nil {
				t.Fatal(err)
			}
			got, err := st.SDKBuild(ctx, "t1", "aa")
			if err != nil || got.Name != "1.0" || !bytes.Equal(got.Code, []byte{1, 2, 3}) || !got.AddedAt.Equal(t0) {
				t.Fatalf("got %+v %v", got, err)
			}
			// Another studio does not see it.
			if _, err := st.SDKBuild(ctx, "t2", "aa"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("another tenant: %v", err)
			}
			if l, _ := st.ListSDKBuilds(ctx, "t2"); len(l) != 0 {
				t.Fatalf("another tenant lists %d", len(l))
			}
			l, err := st.ListSDKBuilds(ctx, "t1")
			if err != nil || len(l) != 2 || l[0].CodeID != "bb" || l[0].Code != nil {
				t.Fatalf("list %+v %v", l, err)
			}
			if err := st.RemoveSDKBuild(ctx, "t2", "aa"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("another tenant removes: %v", err)
			}
			if err := st.RemoveSDKBuild(ctx, "t1", "aa"); err != nil {
				t.Fatal(err)
			}
			if _, err := st.SDKBuild(ctx, "t1", "aa"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("after removal: %v", err)
			}
			for i := 0; ; i++ {
				err := st.PutSDKBuild(ctx, &SDKBuild{TenantID: "t1", CodeID: fmt.Sprintf("c%03d", i), Name: "n", AddedBy: "ada", AddedAt: t0, Code: []byte{9}})
				if errors.Is(err, ErrLimit) {
					if i != MaxSDKBuilds-1 {
						t.Fatalf("limit after %d more", i)
					}
					break
				}
				if err != nil || i > MaxSDKBuilds {
					t.Fatalf("%d: %v", i, err)
				}
			}
		})
	}
}
