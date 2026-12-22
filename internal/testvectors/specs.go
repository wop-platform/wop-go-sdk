// Package testvectors 黄金向量钉版拉取（对齐 java-sdk 构建期模式）：
// 真源 wop-platform/wop-specs，副本不落库，首次取用时缓存命中则复用，否则按 ref+sha256 拉取校验，
// mismatch 即 panic（fail-closed）。升级流程见 CONTRIBUTING：先合 wop-specs PR，
// 再同步 specsRef 与 sha256s 钉版三件套。
package testvectors

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

const (
	specsRef = "a1f7feb5b4af5c9052149e2adfd2063caa102677"
	specsURL = "https://raw.githubusercontent.com/wop-platform/wop-specs/" + specsRef + "/"
)

var sha256s = map[string]string{
	"crypto/crypto-vectors.json":    "c7dd65740a1da9a5cfb804bca0c8b1bd7d4ab967adeb075297677a4bef148736",
	"interop/v1/interop-cases.json": "c920ca1a93ccb3899a659f59fed6ec4652cf9e1b3b58bbdac23c45ac3ed2353e",
}

var fetchOnce sync.Once

// Path 返回向量文件路径（crypto-vectors.json / interop-cases.json），首次调用缓存命中则复用，否则拉取并校验。
func Path(name string) string {
	fetchOnce.Do(fetch)
	return filepath.Join(testdataDir(), name)
}

func testdataDir() string {
	// internal/testvectors → internal/testdata
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "testdata")
}

// cacheHit 报告本地副本是否与钉版 sha256 一致
func cacheHit(path, expected string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) == expected
}

func fetch() {
	dir := testdataDir()
	for src, expected := range sha256s {
		dest := filepath.Join(dir, filepath.Base(src))
		// 本地副本哈希已对：离线命中，省一次外网往返，门禁不再因 raw.githubusercontent 抖动变红
		if cacheHit(dest, expected) {
			continue
		}
		resp, err := http.Get(specsURL + src)
		if err != nil {
			// 并发兜底：拉取失败可能是另一进程刚写好有效副本，回探本地缓存
			if cacheHit(dest, expected) {
				continue
			}
			panic(fmt.Sprintf("wop-specs %s 拉取失败：%v", src, err))
		}
		data, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			if cacheHit(dest, expected) {
				continue
			}
			panic(fmt.Sprintf("wop-specs %s 拉取失败：HTTP %d %v", src, resp.StatusCode, readErr))
		}
		sum := sha256.Sum256(data)
		if digest := hex.EncodeToString(sum[:]); digest != expected {
			panic(fmt.Sprintf("wop-specs %s sha256 mismatch：期望 %s 实得 %s；向量升级须先合 wop-specs PR 再同步钉版", src, expected, digest))
		}
		if err := writeFileAtomic(dest, data); err != nil {
			panic(err)
		}
	}
}

// writeFileAtomic writes via a same-directory temp file + rename so concurrent
// test binaries never observe a truncated cache file.
func writeFileAtomic(dest string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, dest)
}
