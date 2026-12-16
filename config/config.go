package config

// Config 是不可变配置快照（与 JSON camelCase 字段一一对应）。
type Config struct {
	AppKey             string
	Suite              string
	MerchantPrivateKey string
	PlatformPublicKey  string
	ServerRoot         string
	// BackupServerRoots 备用网关根地址（有序，仅全局）。候选集 = [ServerRoot] ++ 本字段
	// （去重保序），仅连接阶段失败时依序切换（config-spec §7.3）。
	BackupServerRoots []string
	ExpiredSeconds    int64
	HTTPClient        HTTPClientConfig
}

// HTTPClientConfig 全局 HTTP 客户端参数（毫秒/次数）。
type HTTPClientConfig struct {
	ConnectTimeout int
	ReadTimeout    int
	// MaxRetryCount 跨网关重试上限，配合 BackupServerRoots 生效（config-spec §7.3）；
	// 0 视为未设置，构造期按缺省 3 处理（本版不可表达显式 0 次重试）。
	MaxRetryCount int
}
