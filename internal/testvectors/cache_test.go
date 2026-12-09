package testvectors

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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
