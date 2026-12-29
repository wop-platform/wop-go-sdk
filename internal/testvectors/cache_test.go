package testvectors

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCacheHit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crypto-vectors.json")
	content := []byte("fake vector content")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}

	// 命中：expected 为内容真实 sha256
	sum := sha256.Sum256(content)
	if !cacheHit(path, hex.EncodeToString(sum[:])) {
		t.Fatal("内容与 sha256 一致应命中")
	}

	// 不命中：expected 传全 0
	if cacheHit(path, "0000000000000000000000000000000000000000000000000000000000000000") {
		t.Fatal("sha256 不符不应命中")
	}

	// 不命中：路径不存在
	if cacheHit(filepath.Join(dir, "missing.json"), hex.EncodeToString(sum[:])) {
		t.Fatal("文件不存在不应命中")
	}
}

func TestWriteFileAtomicConcurrentRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cache.json")
	payloadA := bytes.Repeat([]byte("A"), 256<<10)
	payloadB := bytes.Repeat([]byte("B"), 256<<10)
	if err := writeFileAtomic(path, payloadA); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("read cache: %v", err)
				return
			}
			if !bytes.Equal(got, payloadA) && !bytes.Equal(got, payloadB) {
				t.Errorf("observed partial write: len=%d", len(got))
				return
			}
		}
	}()
	for i := range 20 {
		data := payloadA
		if i%2 == 1 {
			data = payloadB
		}
		if err := writeFileAtomic(path, data); err != nil {
			t.Fatal(err)
		}
	}
	close(done)
	wg.Wait()
}
