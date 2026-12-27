package simple

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Manifests are located by filename so deleting one never has to load any
// manifest body. A corrupt body with the right name must still be moved —
// content-based lookup would have failed to load it and returned not-found.
func TestDeleteOrTrashManifestByFilenameSkipsBodyLoad(t *testing.T) {
	cases := []struct {
		name string
		file string
	}{
		{"deterministic", "1793000000_dev1.json.zst"},
		{"same_second_suffix", "1793000000_dev1_a1b2c3.json.zst"},
		{"legacy_json_ext", "1793000000_dev1.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			metaDir := t.TempDir()
			cloudID := ManifestPathKey("dev1", "1")
			dir := ManifestDir(metaDir, cloudID)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte("not a valid manifest"), 0o644); err != nil {
				t.Fatalf("write corrupt manifest: %v", err)
			}

			ts := time.Unix(1793000000, 0).UTC().Format(time.RFC3339)
			if err := TrashManifest(metaDir, cloudID, ts, "dev1"); err != nil {
				t.Fatalf("TrashManifest on corrupt body: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, tc.file)); !os.IsNotExist(err) {
				t.Fatalf("manifest still in source dir: %v", err)
			}
			trashed := filepath.Join(ManifestTrashDir(metaDir, cloudID), tc.file)
			if _, err := os.Stat(trashed); err != nil {
				t.Fatalf("manifest not in trash: %v", err)
			}
		})
	}
}

func TestTrashManifestAtTimestampOnlyMovesTarget(t *testing.T) {
	metaDir := t.TempDir()
	cloudID := ManifestPathKey("dev1", "1")
	dir := ManifestDir(metaDir, cloudID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	target := time.Unix(1793000000, 0).UTC()
	other := time.Unix(1793003600, 0).UTC()
	files := map[string]string{
		fmt.Sprintf("%d_dev1.json.zst", target.Unix()):        "corrupt target",
		fmt.Sprintf("%d_dev1_a1b2c3.json.zst", target.Unix()): "corrupt target suffix",
		fmt.Sprintf("%d_dev1.json.zst", other.Unix()):         "corrupt other",
		fmt.Sprintf("%d_dev1.json.zst.sha256", target.Unix()): "sidecar",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	// RFC3339 in another zone still names the same unix second.
	ts := target.In(time.FixedZone("UTC+8", 8*3600)).Format(time.RFC3339)
	removed, err := TrashManifestAtTimestamp(metaDir, cloudID, ts)
	if err != nil {
		t.Fatalf("TrashManifestAtTimestamp: %v", err)
	}
	if !removed {
		t.Fatal("expected a manifest to be moved")
	}

	// The sidecar moves with the target manifest; the same-second sibling and
	// the other timestamp stay in place.
	remaining, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(remaining) != 2 {
		t.Fatalf("remaining entries = %d, want 2", len(remaining))
	}
	if _, err := os.Stat(filepath.Join(ManifestTrashDir(metaDir, cloudID), fmt.Sprintf("%d_dev1.json.zst.sha256", target.Unix()))); err != nil {
		t.Fatalf("sidecar not moved with manifest: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%d_dev1.json.zst", other.Unix()))); err != nil {
		t.Fatalf("unrelated manifest removed: %v", err)
	}

	// The same-second sibling is trashed on the next call, then a third call
	// reports no match without loading anything.
	removed, err = TrashManifestAtTimestamp(metaDir, cloudID, target.Format(time.RFC3339))
	if err != nil || !removed {
		t.Fatalf("second call removed=%v err=%v, want true/nil", removed, err)
	}
	removed, err = TrashManifestAtTimestamp(metaDir, cloudID, target.Format(time.RFC3339))
	if err != nil || removed {
		t.Fatalf("third call removed=%v err=%v, want false/nil", removed, err)
	}
}

func TestTrashManifestAtTimestampMissingDir(t *testing.T) {
	removed, err := TrashManifestAtTimestamp(t.TempDir(), "dev1/1", "2026-05-19T10:00:00Z")
	if err != nil || removed {
		t.Fatalf("missing dir: removed=%v err=%v, want false/nil", removed, err)
	}
}
