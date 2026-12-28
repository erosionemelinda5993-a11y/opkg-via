package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
)

// UI languages: Simplified Chinese (default), English, Russian.
// The Web UI sends its language via the X-Lang header (or ?lang=); handlers
// call setLang before producing user-facing messages. CLI never sets it and
// stays Chinese. Only one operation runs at a time (session lock), so a
// process-wide current language is sufficient for task log messages.
const (
	langZH = "zh"
	langEN = "en"
	langRU = "ru"
)

var currentLang atomic.Value // string

func init() { currentLang.Store(langZH) }

func setLang(l string) {
	if l == langZH || l == langEN || l == langRU {
		currentLang.Store(l)
	}
}

func curLang() string {
	if v, ok := currentLang.Load().(string); ok && v != "" {
		return v
	}
	return langZH
}

// negotiateLang picks a language from an explicit choice (X-Lang header or
// ?lang=) first, then Accept-Language. Unknown -> Chinese (product default).
func negotiateLang(explicit, acceptLanguage string) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case "zh", "zh-cn", "zh-hans":
		return langZH
	case "en":
		return langEN
	case "ru":
		return langRU
	}
	for _, part := range strings.Split(acceptLanguage, ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.Split(part, ";")[0]))
		switch {
		case strings.HasPrefix(tag, "zh"):
			return langZH
		case strings.HasPrefix(tag, "ru"):
			return langRU
		case strings.HasPrefix(tag, "en"):
			return langEN
		}
	}
	return langZH
}

func langIndex(l string) int {
	switch l {
	case langEN:
		return 1
	case langRU:
		return 2
	default:
		return 0
	}
}

// tr translates a message key into the current language and formats args.
// Missing keys fall back to the key itself so gaps are visible in tests.
func tr(key string, args ...any) string {
	return trLang(curLang(), key, args...)
}

func trLang(lang, key string, args ...any) string {
	m, ok := serverMessages[key]
	if !ok {
		return key
	}
	s := m[langIndex(lang)]
	if s == "" {
		s = m[0]
	}
	if len(args) == 0 {
		return s
	}
	return fmt.Sprintf(s, args...)
}

// localizedText is a catalog text field in three languages. In JSON it may
// be a plain string (legacy schema: treated as Chinese) or an object
// {"zh": "...", "en": "...", "ru": "..."}.
type localizedText struct {
	ZH string `json:"zh,omitempty"`
	EN string `json:"en,omitempty"`
	RU string `json:"ru,omitempty"`
}

func (t *localizedText) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		t.ZH, t.EN, t.RU = s, "", ""
		return nil
	}
	type plain localizedText
	return json.Unmarshal(data, (*plain)(t))
}

func (t localizedText) MarshalJSON() ([]byte, error) {
	type plain localizedText
	return json.Marshal((*plain)(&t))
}

// get returns the text in lang, falling back to Chinese, then any non-empty.
func (t localizedText) get(lang string) string {
	switch lang {
	case langEN:
		if t.EN != "" {
			return t.EN
		}
	case langRU:
		if t.RU != "" {
			return t.RU
		}
	}
	if t.ZH != "" {
		return t.ZH
	}
	if t.EN != "" {
		return t.EN
	}
	return t.RU
}

func (t localizedText) empty() bool {
	return strings.TrimSpace(t.ZH) == "" && strings.TrimSpace(t.EN) == "" &&
		strings.TrimSpace(t.RU) == ""
}

// catalogCategoryNames maps the internal (Chinese) category key to display
// names. The key itself stays stable in catalog.json for validation.
var catalogCategoryNames = map[string][3]string{
	"代理与 VPN":   {"代理与 VPN", "Proxy & VPN", "Прокси и VPN"},
	"DNS 与广告过滤": {"DNS 与广告过滤", "DNS & Ad Filtering", "DNS и фильтрация рекламы"},
	"下载与文件共享":   {"下载与文件共享", "Downloads & File Sharing", "Загрузки и общий доступ к файлам"},
	"系统工具":      {"系统工具", "System Tools", "Системные инструменты"},
	"开发运行环境":    {"开发运行环境", "Development Runtimes", "Среды разработки"},
	"中文汉化项目":    {"中文汉化项目", "Chinese-localized Projects", "Проекты с китайской локализацией"},
}

func categoryName(key, lang string) string {
	if names, ok := catalogCategoryNames[key]; ok {
		if s := names[langIndex(lang)]; s != "" {
			return s
		}
	}
	return key
}

// serverMessages: key -> {zh, en, ru}. Format verbs must match across
// languages. Safety wording (no silent fallback, overwrite warnings) must
// stay equivalent in all three.
var serverMessages = map[string][3]string{
	// generic / web
	"bad_request":               {"请求格式错误", "Malformed request", "Некорректный запрос"},
	"not_logged_in":             {"未登录", "Not logged in", "Вы не вошли в систему"},
	"bad_csrf":                  {"CSRF token 不正确", "Invalid CSRF token", "Неверный CSRF-токен"},
	"login_rate_limit":          {"登录失败次数过多，请 5 分钟后再试", "Too many failed login attempts; try again in 5 minutes", "Слишком много неудачных попыток входа; повторите через 5 минут"},
	"bad_password":              {"密码不正确", "Incorrect password", "Неверный пароль"},
	"init_config_fail":          {"初始化配置失败: %w", "Failed to initialize config: %w", "Не удалось инициализировать конфигурацию: %w"},
	"cleanup_stale_fail":        {"清理残留临时规则失败: %v", "Failed to clean up leftover temporary rules: %v", "Не удалось удалить оставшиеся временные правила: %v"},
	"catalog_no_entry":          {"清单中没有条目: %q", "Catalog has no entry: %q", "В каталоге нет записи: %q"},
	"action_not_allowed":        {"不允许的操作: %q", "Action not allowed: %q", "Действие не разрешено: %q"},
	"ipk_url_scheme":            {"ipk URL 应为 http(s) 直链", "ipk URL must be an http(s) direct link", "URL ipk должен быть прямой http(s)-ссылкой"},
	"kind_invalid":              {"kind 应为 upgradable 或 installed", "kind must be upgradable or installed", "kind должен быть upgradable или installed"},
	"opkg_list_fail":            {"opkg %s 失败: %v %s", "opkg %s failed: %v %s", "opkg %s завершился с ошибкой: %v %s"},
	"upload_fail":               {"上传失败（上限 %d MiB）: %v", "Upload failed (limit %d MiB): %v", "Ошибка загрузки (лимит %d MiB): %v"},
	"only_ipk":                  {"只接受 .ipk 文件", "Only .ipk files are accepted", "Принимаются только файлы .ipk"},
	"install_confirmed_ipk":     {"安装已确认的 ipk: %s（SHA256 %s）", "Installing confirmed ipk: %s (SHA256 %s)", "Установка подтверждённого ipk: %s (SHA256 %s)"},
	"download_via":              {"经 %s 下载 %s", "Downloading via %s: %s", "Загрузка через %s: %s"},
	"download_no_route_retry":   {"下载无路由，添加临时 oif 规则后重试", "No route for download; adding temporary oif rule and retrying", "Нет маршрута для загрузки; добавляем временное правило oif и повторяем"},
	"download_fail_no_fallback": {"下载失败（未回退直连）: %w", "Download failed (no fallback to direct connection): %w", "Загрузка не удалась (без перехода на прямое соединение): %w"},
	"download_done":             {"下载完成 %d 字节，最终 URL %s", "Download complete: %d bytes, final URL %s", "Загрузка завершена: %d байт, конечный URL %s"},
	"downloaded_not_ipk":        {"下载的文件不是合法 ipk: %w", "Downloaded file is not a valid ipk: %w", "Скачанный файл не является корректным ipk: %w"},
	"staged_ipk":                {"待确认 ipk: %s，%d 字节，SHA256 %s，包 %s %s (%s)", "ipk awaiting confirmation: %s, %d bytes, SHA256 %s, package %s %s (%s)", "ipk ожидает подтверждения: %s, %d байт, SHA256 %s, пакет %s %s (%s)"},
	"staged_confirm_hint":       {"下载完成，请核对 SHA256 后在上方确认区点「第二步：确认安装此 ipk」；确认安装沿用本次下载的出口，装完恢复默认", "Download complete. Check the SHA256, then click \"Step 2: confirm installing this ipk\" in the confirmation area above; the install reuses this download's egress and the default is restored afterwards", "Загрузка завершена. Проверьте SHA256 и нажмите «Шаг 2: подтвердить установку этого ipk» в области подтверждения выше; установка использует выход этой загрузки, затем восстанавливается выход по умолчанию"},
	"restored_no_rule":          {"未添加临时规则，出口选择仅本次有效（已恢复默认）", "No temporary rule was added; the egress choice applied to this operation only (default restored)", "Временное правило не добавлялось; выбор выхода действовал только для этой операции (восстановлено по умолчанию)"},
	"restored_default":          {"出口选择仅本次有效，未做常驻更改（已恢复默认）", "The egress choice applied to this operation only; no permanent change was made (default restored)", "Выбор выхода действовал только для этой операции; постоянных изменений не вносилось (восстановлено по умолчанию)"},
	"restore_fail":              {"恢复默认失败: %s", "Failed to restore default egress: %s", "Не удалось восстановить выход по умолчанию: %s"},
	"restore_error_log":         {"恢复默认出口时出错: %v", "Error restoring default egress: %v", "Ошибка при восстановлении выхода по умолчанию: %v"},

	// task / opkg
	"task_busy":               {"已有操作正在进行，请等待完成或先取消", "Another operation is already running; wait for it or cancel it first", "Другая операция уже выполняется; дождитесь её завершения или отмените"},
	"task_failed":             {"操作失败: %s", "Operation failed: %s", "Операция завершилась с ошибкой: %s"},
	"task_done":               {"操作完成", "Operation complete", "Операция завершена"},
	"session_lock_busy":       {"另一个 opkg-via 操作正在进行（会话锁被占用）", "Another opkg-via operation is running (session lock held)", "Выполняется другая операция opkg-via (блокировка сессии занята)"},
	"opkg_action_not_allowed": {"不允许的 opkg 操作: %q", "opkg action not allowed: %q", "Действие opkg не разрешено: %q"},
	"fill_packages":           {"请填写要安装的包名", "Enter package names to install", "Укажите имена пакетов для установки"},
	"cleanup_stale_error":     {"清理残留临时规则时出错: %v", "Error cleaning up leftover temporary rules: %v", "Ошибка при удалении оставшихся временных правил: %v"},
	"task_start":              {"开始操作 %s，出口: %s（仅本次有效）", "Starting %s, egress: %s (this operation only)", "Начало операции %s, выход: %s (только для этой операции)"},
	"warn_insecure":           {"警告: 本次操作已显式允许不校验证书", "Warning: certificate verification is explicitly disabled for this operation", "Предупреждение: для этой операции явно отключена проверка сертификата"},
	"probe_no_route":          {"绑定网口预检无路由（%s），添加临时 oif 规则后重试", "Bound-interface preflight found no route (%s); adding temporary oif rule and retrying", "Предварительная проверка через интерфейс не нашла маршрута (%s); добавляем временное правило oif и повторяем"},
	"probe_fail_no_fallback":  {"出口预检失败（%s）: %s。未回退直连", "Egress preflight failed (%s): %s. No fallback to direct connection", "Предварительная проверка выхода не пройдена (%s): %s. Перехода на прямое соединение не было"},
	"probe_pass_log":          {"预检通过: %s -> HTTP %d，源地址 %s，解析 IP %s，耗时 %dms", "Preflight passed: %s -> HTTP %d, source %s, resolved IP %s, %dms", "Предварительная проверка пройдена: %s -> HTTP %d, источник %s, разрешённый IP %s, %d мс"},
	"run_opkg_update":         {"执行 opkg update", "Running opkg update", "Выполняется opkg update"},
	"opkg_update_fail":        {"opkg update 失败: %w", "opkg update failed: %w", "opkg update завершился с ошибкой: %w"},
	"skip_update_nothing":     {"已跳过 update（无事可做）", "Update skipped (nothing to do)", "Обновление пропущено (делать нечего)"},
	"download_all_first":      {"先下载全部包: opkg %s", "Downloading all packages first: opkg %s", "Сначала загружаем все пакеты: opkg %s"},
	"download_phase_fail":     {"下载阶段失败，未安装任何包: %w", "Download phase failed; nothing was installed: %w", "Этап загрузки не удался; ничего не установлено: %w"},
	"download_only_fallback":  {"download-only 阶段失败（%v），改为直接安装本地文件，依赖仍经所选出口下载", "download-only phase failed (%v); installing the local file directly, dependencies still download via the selected egress", "Этап download-only не удался (%v); устанавливаем локальный файл напрямую, зависимости по-прежнему загружаются через выбранный выход"},
	"download_done_install":   {"下载完成，开始安装", "Download complete, starting installation", "Загрузка завершена, начинаем установку"},
	"run_opkg":                {"执行 opkg %s", "Running opkg %s", "Выполняется opkg %s"},
	"install_phase_fail":      {"安装阶段失败: %w", "Installation phase failed: %w", "Этап установки завершился с ошибкой: %w"},
	"start_opkg_fail":         {"启动 opkg 失败: %w", "Failed to start opkg: %w", "Не удалось запустить opkg: %w"},
	"op_cancelled":            {"操作已取消", "Operation cancelled", "Операция отменена"},

	// custom command
	"custom_cmd_empty":          {"命令为空，未执行", "Command is empty; nothing was run", "Команда пуста; ничего не выполнено"},
	"custom_cmd_too_long":       {"命令过长（上限 %d KiB），未执行", "Command too long (limit %d KiB); nothing was run", "Команда слишком длинная (предел %d КиБ); ничего не выполнено"},
	"custom_proxy_started":      {"已在本机回环启动临时借道代理，下载经网口 %s 出站（任务结束即关闭）", "Temporary egress proxy started on loopback; downloads leave via interface %s (closed when the task ends)", "Временный прокси выхода запущен на loopback; загрузки идут через интерфейс %s (закроется по завершении задачи)"},
	"custom_proxy_start_fail":   {"启动临时借道代理失败: %v", "Failed to start the temporary egress proxy: %v", "Не удалось запустить временный прокси выхода: %v"},
	"custom_proxy_connect_fail": {"借道代理连接 %s 失败（未回退直连）: %v", "Egress proxy failed to connect to %s (no fallback to direct): %v", "Прокси выхода не смог подключиться к %s (без перехода на прямое соединение): %v"},
	"custom_cmd_start":          {"运行自定义命令，出口: %s（仅本次有效）", "Running custom command, egress: %s (this operation only)", "Выполняется пользовательская команда, выход: %s (только для этой операции)"},
	"custom_cmd_default_warn":   {"注意: 当前为系统默认出口，命令及其下载直连运行，不借道", "Note: system default egress selected; the command and its downloads run direct, with no detour", "Внимание: выбран выход по умолчанию; команда и её загрузки идут напрямую, без обхода"},
	"custom_cmd_boundary_warn":  {"注意: 遵守代理环境变量的下载（curl/wget/git、opkg 经 wget shim）会借所选出口；脚本若硬编码 DNS、直连 IP、自带下载器忽略代理或改路由/防火墙，其流量可能不走所选出口，无法保证全部 fail-closed。隧道不通时借道下载会报错，不静默直连。命令若以 setsid/nohup 等方式后台化/守护化，取消或超时后该进程仍可能以 root 继续运行、不在管控内，其后续下载不保证借道（临时代理已关闭，可能直连）", "Note: downloads that honor proxy environment variables (curl/wget/git, opkg via the wget shim) use the selected egress; a script that hardcodes DNS, dials IPs directly, ships its own downloader ignoring proxy env, or rewrites routing/firewall may bypass it — full fail-closed cannot be guaranteed for arbitrary commands. If the tunnel is down, borrowed downloads error out instead of silently going direct. If the command daemonizes itself (setsid/nohup/background), that process may keep running as root after cancel/timeout, outside this task's control, and its later downloads are not guaranteed to use the selected egress (the temporary proxy is closed; it may go direct)", "Внимание: загрузки, учитывающие переменные прокси (curl/wget/git, opkg через wget shim), идут через выбранный выход; скрипт с жёстко заданным DNS, прямыми IP, собственным загрузчиком, игнорирующим прокси, или меняющий маршрутизацию/межсетевой экран, может обойти его — полный fail-closed для произвольных команд не гарантируется. Если туннель недоступен, загрузки через обход завершатся ошибкой, а не тихим прямым соединением. Если команда уходит в фон/становится демоном (setsid/nohup/&), этот процесс может продолжать работать от root после отмены/тайм-аута вне контроля задачи, и его последующие загрузки не гарантируются через выбранный выход (временный прокси закрыт; возможно прямое соединение)"},
	"custom_cmd_start_fail":     {"启动命令失败: %v", "Failed to start command: %v", "Не удалось запустить команду: %v"},
	"custom_cmd_timeout":        {"命令超时（上限 %s），已终止进程组", "Command timed out (limit %s); process group terminated", "Команда превысила лимит времени (%s); группа процессов завершена"},
	"custom_cmd_exit":           {"命令退出码 %d", "Command exited with code %d", "Команда завершилась с кодом %d"},
	"readonly_not_allowed":      {"不允许的只读命令: %v", "Read-only command not allowed: %v", "Команда только для чтения не разрешена: %v"},

	// egress spec / config
	"iface_name_invalid":   {"网口名不合法: %q", "Invalid interface name: %q", "Недопустимое имя интерфейса: %q"},
	"proxy_invalid":        {"代理地址不合法（应为 socks5://主机:端口 或 http://主机:端口）: %q", "Invalid proxy address (expected socks5://host:port or http://host:port): %q", "Недопустимый адрес прокси (ожидается socks5://хост:порт или http://хост:порт): %q"},
	"proxy_no_port":        {"代理地址缺少端口: %q", "Proxy address is missing a port: %q", "В адресе прокси не указан порт: %q"},
	"egress_mode_unknown":  {"未知出口模式: %q", "Unknown egress mode: %q", "Неизвестный режим выхода: %q"},
	"dns_must_ip":          {"DNS 服务器应为 IP 地址: %q", "DNS server must be an IP address: %q", "DNS-сервер должен быть IP-адресом: %q"},
	"describe_iface":       {"网口 %s", "interface %s", "интерфейс %s"},
	"describe_proxy":       {"代理 %s", "proxy %s", "прокси %s"},
	"describe_default":     {"系统默认出口", "system default egress", "выход по умолчанию"},
	"package_name_invalid": {"包名不合法: %q", "Invalid package name: %q", "Недопустимое имя пакета: %q"},
	"parse_config_fail":    {"解析配置 %s: %w", "Failed to parse config %s: %w", "Не удалось разобрать конфигурацию %s: %w"},

	// downloader
	"too_many_redirects":     {"重定向次数超过 10", "More than 10 redirects", "Более 10 перенаправлений"},
	"redirect_downgrade":     {"拒绝 https 降级到 http 的重定向: %s", "Refusing https-to-http redirect downgrade: %s", "Отказ от перенаправления с https на http: %s"},
	"iface_ipv4_only":        {"网口模式暂只支持 IPv4 目标: %s", "Interface mode currently supports IPv4 targets only: %s", "Режим интерфейса пока поддерживает только IPv4: %s"},
	"dns_via_iface":          {"DNS %s -> %v（经网口 %s）", "DNS %s -> %v (via interface %s)", "DNS %s -> %v (через интерфейс %s)"},
	"connect_via_iface_fail": {"经网口 %s 连接 %s 失败: %w", "Connecting via interface %s to %s failed: %w", "Подключение через интерфейс %s к %s не удалось: %w"},
	"socks_connect_fail":     {"连接 SOCKS5 代理 %s 失败: %w", "Connecting to SOCKS5 proxy %s failed: %w", "Подключение к SOCKS5-прокси %s не удалось: %w"},
	"socks_handshake_fail":   {"SOCKS5 握手失败: %w", "SOCKS5 handshake failed: %w", "Ошибка рукопожатия SOCKS5: %w"},
	"socks_auth_rejected":    {"SOCKS5 代理拒绝认证方式", "SOCKS5 proxy rejected the authentication method", "SOCKS5-прокси отклонил способ аутентификации"},
	"socks_cred_too_long":    {"SOCKS5 用户名/密码过长", "SOCKS5 username/password too long", "Имя пользователя/пароль SOCKS5 слишком длинные"},
	"socks_auth_fail":        {"SOCKS5 用户名/密码认证失败", "SOCKS5 username/password authentication failed", "Аутентификация SOCKS5 по имени/паролю не удалась"},
	"domain_too_long":        {"域名过长", "Domain name too long", "Слишком длинное доменное имя"},
	"socks_connect_cmd_fail": {"SOCKS5 CONNECT 失败: %w", "SOCKS5 CONNECT failed: %w", "SOCKS5 CONNECT не удался: %w"},
	"socks_connect_rejected": {"SOCKS5 CONNECT 被拒绝，reply=%d", "SOCKS5 CONNECT rejected, reply=%d", "SOCKS5 CONNECT отклонён, reply=%d"},
	"socks_bad_addr_type":    {"SOCKS5 响应地址类型不合法", "Invalid address type in SOCKS5 response", "Недопустимый тип адреса в ответе SOCKS5"},
	"url_invalid":            {"URL 不合法: %w", "Invalid URL: %w", "Недопустимый URL: %w"},
	"ftp_unsupported":        {"不支持 ftp:// 下载", "ftp:// downloads are not supported", "Загрузки по ftp:// не поддерживаются"},
	"scheme_unsupported":     {"不支持的 URL scheme: %q", "Unsupported URL scheme: %q", "Неподдерживаемая схема URL: %q"},
	"http_upgraded_https":    {"已知源 %s 支持 HTTPS，已将 http 自动升为 https", "Known source %s supports HTTPS; upgraded http to https automatically", "Известный источник %s поддерживает HTTPS; http автоматически заменён на https"},
	"file_host_unsupported":  {"不支持远程 file:// 主机 %q", "Remote file:// host %q is not supported", "Удалённый хост file:// %q не поддерживается"},
	"download_retry":         {"下载中断（第 %d 次尝试）: %v；%s 后断点续传重试", "Download interrupted (attempt %d): %v; resuming in %s", "Загрузка прервана (попытка %d): %v; возобновление через %s"},
	"tls_verify_fail":        {"TLS 证书校验失败（未启用「当次允许不校验证书」）: %w", "TLS certificate verification failed (\"allow unverified certificate for this operation\" is off): %w", "Проверка TLS-сертификата не пройдена (опция «разрешить непроверенный сертификат для этой операции» выключена): %w"},
	"server_no_resume":       {"服务器不支持断点续传，从头下载", "Server does not support resume; restarting download", "Сервер не поддерживает докачку; загружаем сначала"},
	"content_range_mismatch": {"Content-Range 起点 %d 与本地已下载 %d 不一致", "Content-Range start %d does not match %d bytes already downloaded", "Начало Content-Range %d не совпадает с уже загруженными %d байтами"},
	"file_too_large":         {"文件过大（>%d 字节上限）", "File too large (>%d byte limit)", "Файл слишком большой (лимит %d байт)"},
	"download_incomplete":    {"下载不完整: 得到 %d 字节，期望 %d", "Incomplete download: got %d bytes, expected %d", "Неполная загрузка: получено %d байт, ожидалось %d"},
	"download_stalled":       {"下载停滞超过 %s，已中断", "Download stalled for over %s; aborted", "Загрузка зависла более чем на %s; прервана"},
	"file_over_limit":        {"文件超过大小上限 %d 字节", "File exceeds the %d byte size limit", "Файл превышает лимит размера %d байт"},
	"probe_target_scheme":    {"探测目标应为 http(s) URL", "Probe target must be an http(s) URL", "Цель проверки должна быть http(s)-URL"},

	// dns
	"dns_name_invalid":   {"域名不合法: %q", "Invalid domain name: %q", "Недопустимое доменное имя: %q"},
	"dns_label_invalid":  {"域名标签不合法: %q", "Invalid domain label: %q", "Недопустимая метка домена: %q"},
	"dns_trunc_name":     {"DNS 报文截断（name）", "Truncated DNS message (name)", "Обрезанное DNS-сообщение (name)"},
	"dns_trunc_pointer":  {"DNS 报文截断（pointer）", "Truncated DNS message (pointer)", "Обрезанное DNS-сообщение (pointer)"},
	"dns_pointer_loop":   {"DNS 压缩指针循环", "DNS compression pointer loop", "Цикл указателей сжатия DNS"},
	"dns_label_type":     {"DNS 标签类型不合法", "Invalid DNS label type", "Недопустимый тип метки DNS"},
	"dns_trunc_label":    {"DNS 报文截断（label）", "Truncated DNS message (label)", "Обрезанное DNS-сообщение (label)"},
	"dns_too_short":      {"DNS 响应太短", "DNS response too short", "Слишком короткий ответ DNS"},
	"dns_id_mismatch":    {"DNS 响应 ID 不匹配 (%d != %d)", "DNS response ID mismatch (%d != %d)", "Несовпадение ID ответа DNS (%d != %d)"},
	"dns_not_response":   {"不是 DNS 响应报文", "Not a DNS response message", "Это не ответное DNS-сообщение"},
	"dns_trunc_question": {"DNS 报文截断（question）", "Truncated DNS message (question)", "Обрезанное DNS-сообщение (question)"},
	"dns_trunc_answer":   {"DNS 报文截断（answer header）", "Truncated DNS message (answer header)", "Обрезанное DNS-сообщение (answer header)"},
	"dns_trunc_rdata":    {"DNS 报文截断（rdata）", "Truncated DNS message (rdata)", "Обрезанное DNS-сообщение (rdata)"},
	"dns_nxdomain":       {"DNS: %s 不存在 (NXDOMAIN)", "DNS: %s does not exist (NXDOMAIN)", "DNS: %s не существует (NXDOMAIN)"},
	"dns_rcode":          {"DNS 服务器 %s 返回 rcode=%d", "DNS server %s returned rcode=%d", "DNS-сервер %s вернул rcode=%d"},
	"dns_no_server":      {"无可用 DNS 服务器", "No DNS server available", "Нет доступного DNS-сервера"},
	"dns_resolve_fail":   {"经网口 %s 解析 %s 失败: %w", "Resolving via interface %s: %s failed: %w", "Разрешение через интерфейс %s: %s не удалось: %w"},
	"dns_bad_answer":     {"DNS 为 %s 返回了不可接受的地址 %v（疑似污染或 fake-IP），已拒绝", "DNS returned for %s unacceptable addresses %v (possible poisoning or fake-IP); rejected", "DNS вернул для %s недопустимые адреса %v (возможна подмена или fake-IP); отклонено"},
	"dns_no_a":           {"DNS: %s 无 A 记录", "DNS: %s has no A record", "DNS: у %s нет A-записи"},
	"dns_cname_loop":     {"DNS: %s CNAME 跳数过多", "DNS: too many CNAME hops for %s", "DNS: слишком много переходов CNAME для %s"},

	// netlink / temp route
	"netlink_bad_len":    {"netlink 响应长度不合法", "Invalid netlink response length", "Недопустимая длина ответа netlink"},
	"add_oif_fail":       {"添加临时 oif 规则失败: %w", "Failed to add temporary oif rule: %w", "Не удалось добавить временное правило oif: %w"},
	"del_oif_fail":       {"删除临时 oif 规则失败: %w", "Failed to delete temporary oif rule: %w", "Не удалось удалить временное правило oif: %w"},
	"add_route_fail":     {"添加临时默认路由失败: %w", "Failed to add temporary default route: %w", "Не удалось добавить временный маршрут по умолчанию: %w"},
	"del_route_fail":     {"删除临时默认路由失败: %w", "Failed to delete temporary default route: %w", "Не удалось удалить временный маршрут по умолчанию: %w"},
	"rule_slot_full":     {"临时规则的 pref/表号范围已被占满，拒绝执行", "Temporary rule pref/table range is exhausted; refusing to proceed", "Диапазон pref/таблиц для временных правил исчерпан; выполнение отклонено"},
	"oif_rule_remains":   {"临时 oif 规则仍存在 (pref %d table %d oif %s)", "Temporary oif rule still exists (pref %d table %d oif %s)", "Временное правило oif всё ещё существует (pref %d table %d oif %s)"},
	"temp_route_remains": {"临时默认路由仍存在 (table %d dev %s)", "Temporary default route still exists (table %d dev %s)", "Временный маршрут по умолчанию всё ещё существует (table %d dev %s)"},
	"temp_rule_held":     {"临时规则由运行中的进程 PID %d 持有，未清理", "Temporary rule is held by running process PID %d; not cleaned up", "Временное правило удерживается работающим процессом PID %d; не удалено"},
	"temp_rule_cleaned":  {"已清理残留临时规则（网口 %s，pref %d，表 %d），已恢复默认", "Cleaned up leftover temporary rule (interface %s, pref %d, table %d); default restored", "Удалено оставшееся временное правило (интерфейс %s, pref %d, таблица %d); восстановлено по умолчанию"},
	"iface_not_exist":    {"网口 %s 不存在: %w", "Interface %s does not exist: %w", "Интерфейс %s не существует: %w"},
	"iface_no_gateway":   {"网口 %s 是以太网口且现有路由表中找不到它的默认网关，无法临时借道；请确认该连接已启用并「用于访问互联网」，或改用代理模式", "Interface %s is an Ethernet interface and no default gateway for it was found in the routing tables, so temporary egress is impossible; make sure the connection is enabled and set to \"Use for Internet access\", or use proxy mode", "Интерфейс %s — Ethernet, и шлюз по умолчанию для него не найден в таблицах маршрутизации, поэтому временный выход невозможен; убедитесь, что соединение включено и отмечено «Использовать для доступа в Интернет», или используйте режим прокси"},
	"temp_rule_added":    {"已临时添加 oif 策略规则（pref %d，表 %d，dev %s%s），操作结束后自动删除", "Temporarily added oif policy rule (pref %d, table %d, dev %s%s); it will be removed automatically after the operation", "Временно добавлено правило политики oif (pref %d, таблица %d, dev %s%s); после операции оно будет удалено автоматически"},
	"temp_rule_gateway":  {"，网关 %s", ", gateway %s", ", шлюз %s"},
	"temp_rule_removed":  {"临时 oif 规则与路由已删除并核对消失，已恢复默认", "Temporary oif rule and route deleted and verified gone; default restored", "Временное правило oif и маршрут удалены и проверены; восстановлено по умолчанию"},

	// ipk / staging / ifaces
	"ipk_too_small":          {"文件太小，不是 ipk", "File too small to be an ipk", "Файл слишком мал для ipk"},
	"ipk_bad_gzip":           {"不是 ipk（gzip 头不合法）: %w", "Not an ipk (invalid gzip header): %w", "Не ipk (некорректный заголовок gzip): %w"},
	"ipk_tar_broken":         {"ipk tar 结构损坏: %w", "Corrupt ipk tar structure: %w", "Повреждённая структура tar в ipk: %w"},
	"ipk_debian_binary":      {"ipk debian-binary 内容不是 2.0", "ipk debian-binary content is not 2.0", "Содержимое debian-binary в ipk не равно 2.0"},
	"ipk_incomplete":         {"ipk 结构不完整（debian-binary=%v control=%v data=%v）", "Incomplete ipk structure (debian-binary=%v control=%v data=%v)", "Неполная структура ipk (debian-binary=%v control=%v data=%v)"},
	"ipk_ar_header":          {"ar 头不合法", "Invalid ar header", "Некорректный заголовок ar"},
	"ipk_ar_incomplete":      {"ipk (ar) 结构不完整", "Incomplete ipk (ar) structure", "Неполная структура ipk (ar)"},
	"control_tar_broken":     {"control.tar 损坏: %w", "Corrupt control.tar: %w", "Повреждён control.tar: %w"},
	"control_missing":        {"control.tar 中没有 control 文件", "No control file in control.tar", "В control.tar нет файла control"},
	"control_fields_missing": {"control 缺少 Package/Version/Architecture 字段", "control is missing Package/Version/Architecture fields", "В control отсутствуют поля Package/Version/Architecture"},
	"control_pkg_invalid":    {"control 中包名不合法: %q", "Invalid package name in control: %q", "Недопустимое имя пакета в control: %q"},
	"staging_id_invalid":     {"staging id 不合法", "Invalid staging id", "Недопустимый staging id"},
	"staging_not_found":      {"找不到待确认的 ipk（可能已过期）", "Staged ipk not found (it may have expired)", "Подготовленный ipk не найден (возможно, срок истёк)"},
	"iface_hint_loopback":    {"回环", "loopback", "петлевой"},
	"iface_warn_loopback":    {"回环口不能出网，不要选", "Loopback cannot reach the network; do not select it", "Петлевой интерфейс не выходит в сеть; не выбирайте его"},
	"iface_hint_bridge":      {"LAN 网桥", "LAN bridge", "LAN-мост"},
	"iface_warn_bridge":      {"这是局域网口，绑定它下载会失败，不要选", "This is a LAN interface; downloads bound to it will fail. Do not select it", "Это LAN-интерфейс; загрузки с привязкой к нему не пройдут. Не выбирайте его"},
	"iface_hint_tun_engine":  {"OpkgTun/TUN 引擎口", "OpkgTun/TUN engine interface", "Интерфейс движка OpkgTun/TUN"},
	"iface_warn_tun_engine":  {"这类接口由 sing-box/mihomo 等引擎接管转发流量，路由器本机绑定通常不通；请改用代理模式填引擎的本地 mixed 端口", "This interface is managed by an engine such as sing-box/mihomo for forwarded traffic; binding router-local traffic to it usually fails. Use proxy mode with the engine's local mixed port instead", "Этот интерфейс управляется движком (sing-box/mihomo) для транзитного трафика; привязка локального трафика роутера к нему обычно не работает. Используйте режим прокси с локальным mixed-портом движка"},
	"iface_hint_wg":          {"WireGuard/AmneziaWG 隧道", "WireGuard/AmneziaWG tunnel", "Туннель WireGuard/AmneziaWG"},
	"iface_hint_ovpn":        {"OpenVPN/TUN 隧道", "OpenVPN/TUN tunnel", "Туннель OpenVPN/TUN"},
	"iface_hint_ppp":         {"PPPoE/PPP 拨号", "PPPoE/PPP dial-up", "PPPoE/PPP-подключение"},
	"iface_hint_eth":         {"以太网口（可能是 WAN）", "Ethernet interface (possibly WAN)", "Ethernet-интерфейс (возможно, WAN)"},
	"iface_hint_wifi":        {"无线口", "wireless interface", "беспроводной интерфейс"},
	"iface_warn_wifi":        {"无线口一般是 LAN 侧，确认它确实是上行再选", "Wireless interfaces are usually on the LAN side; select only if it really is an uplink", "Беспроводные интерфейсы обычно со стороны LAN; выбирайте, только если это действительно аплинк"},
	"iface_hint_other":       {"其他接口", "other interface", "другой интерфейс"},
	"iface_warn_down":        {"接口当前未启用（down）", "Interface is currently down", "Интерфейс сейчас выключен (down)"},

	// catalog
	"catalog_bad_size":                  {"清单大小不合法: %d 字节", "Invalid catalog size: %d bytes", "Недопустимый размер каталога: %d байт"},
	"catalog_parse_fail":                {"清单 JSON 解析失败: %w", "Failed to parse catalog JSON: %w", "Не удалось разобрать JSON каталога: %w"},
	"catalog_schema":                    {"清单 schema_version 缺失或不支持（应为 1）", "Catalog schema_version missing or unsupported (expected 1)", "schema_version каталога отсутствует или не поддерживается (ожидается 1)"},
	"catalog_updated_at_missing":        {"清单 updated_at 缺失", "Catalog updated_at is missing", "В каталоге отсутствует updated_at"},
	"catalog_count_invalid":             {"清单条目数不合法: %d", "Invalid catalog entry count: %d", "Недопустимое число записей каталога: %d"},
	"catalog_entry_not_object":          {"清单第 %d 条不是对象", "Catalog entry #%d is not an object", "Запись каталога №%d не является объектом"},
	"catalog_entry_missing_field":       {"清单第 %d 条缺少必填字段 %s", "Catalog entry #%d is missing required field %s", "В записи каталога №%d отсутствует обязательное поле %s"},
	"catalog_entry_type_error":          {"清单第 %d 条字段类型错误: %w", "Catalog entry #%d has a field type error: %w", "В записи каталога №%d ошибка типа поля: %w"},
	"catalog_entry_invalid":             {"清单条目 %q 不合法: %w", "Catalog entry %q is invalid: %w", "Запись каталога %q некорректна: %w"},
	"catalog_id_duplicate":              {"清单条目 id 重复: %s", "Duplicate catalog entry id: %s", "Дублирующийся id записи каталога: %s"},
	"catalog_id_invalid":                {"id 不合法: %q", "Invalid id: %q", "Недопустимый id: %q"},
	"catalog_name_desc_empty":           {"name/description 不能为空", "name/description must not be empty", "name/description не должны быть пустыми"},
	"catalog_category_unknown":          {"未知分类: %q", "Unknown category: %q", "Неизвестная категория: %q"},
	"catalog_archs_empty":               {"architectures 不能为空", "architectures must not be empty", "architectures не должен быть пустым"},
	"catalog_arch_unknown":              {"未知架构: %q", "Unknown architecture: %q", "Неизвестная архитектура: %q"},
	"catalog_homepage_invalid":          {"homepage 不合法: %w", "Invalid homepage: %w", "Недопустимый homepage: %w"},
	"catalog_feed_packages":             {"feed 条目必须有 1–8 个包名", "feed entry must have 1-8 package names", "Запись feed должна содержать 1–8 имён пакетов"},
	"catalog_thirdparty_packages":       {"thirdparty-feed 条目必须有 1–8 个包名", "thirdparty-feed entry must have 1-8 package names", "Запись thirdparty-feed должна содержать 1–8 имён пакетов"},
	"catalog_feed_name_invalid":         {"feed_name 不合法: %q", "Invalid feed_name: %q", "Недопустимый feed_name: %q"},
	"catalog_feed_conf_invalid":         {"feed_conf_file 不合法: %q", "Invalid feed_conf_file: %q", "Недопустимый feed_conf_file: %q"},
	"catalog_url_invalid":               {"url 不合法: %w", "Invalid url: %w", "Недопустимый url: %w"},
	"catalog_url_placeholder":           {"url 含不允许的占位符: %s", "url contains a disallowed placeholder: %s", "url содержит недопустимый заполнитель: %s"},
	"catalog_method_unknown":            {"未知安装方式: %q", "Unknown install method: %q", "Неизвестный способ установки: %q"},
	"catalog_https_required":            {"应为 https URL: %q", "Must be an https URL: %q", "Должен быть https-URL: %q"},
	"catalog_url_userinfo":              {"URL 不得含用户信息", "URL must not contain user info", "URL не должен содержать данные пользователя"},
	"catalog_feed_template_missing":     {"feed_url_template 缺失", "feed_url_template is missing", "Отсутствует feed_url_template"},
	"catalog_feed_template_placeholder": {"feed_url_template 含不允许的占位符: %s", "feed_url_template contains a disallowed placeholder: %s", "feed_url_template содержит недопустимый заполнитель: %s"},
	"catalog_feed_template_invalid":     {"feed_url_template 不是合法 http(s) URL: %q", "feed_url_template is not a valid http(s) URL: %q", "feed_url_template не является корректным http(s)-URL: %q"},
	"catalog_text_control_chars":        {"清单条目文本含控制字符（换行等），已拒绝", "Catalog entry text contains control characters (e.g. newline); rejected", "Текст записи каталога содержит управляющие символы (например, перевод строки); отклонено"},
	"catalog_url_shell_chars":           {"清单 URL 含 shell 元字符或控制字符，已拒绝", "Catalog URL contains shell metacharacters or control characters; rejected", "URL каталога содержит метасимволы shell или управляющие символы; отклонено"},
	"catalog_feed_template_chars":       {"feed_url_template 含不允许的字符", "feed_url_template contains disallowed characters", "feed_url_template содержит недопустимые символы"},
	"catalog_downloaded_invalid_note":   {"已下载的清单校验失败（%s），已改用内置清单", "Downloaded catalog failed validation (%s); using the built-in catalog instead", "Скачанный каталог не прошёл проверку (%s); используется встроенный каталог"},
	"catalog_update_via":                {"经 %s 更新插件清单: %s", "Updating plugin catalog via %s: %s", "Обновление каталога плагинов через %s: %s"},
	"catalog_download_fail":             {"清单下载失败（未回退直连，继续使用现有清单）: %w", "Catalog download failed (no fallback to direct connection; keeping the current catalog): %w", "Загрузка каталога не удалась (без перехода на прямое соединение; текущий каталог сохранён): %w"},
	"catalog_new_invalid":               {"新清单校验失败，未替换现有清单: %w", "New catalog failed validation; current catalog was not replaced: %w", "Новый каталог не прошёл проверку; текущий каталог не заменён: %w"},
	"catalog_updated":                   {"清单已更新: %d 条，版本日期 %s（下载 %d 字节）", "Catalog updated: %d entries, dated %s (%d bytes downloaded)", "Каталог обновлён: %d записей, дата %s (скачано %d байт)"},
	"catalog_arch_unsupported":          {"该条目不支持本机架构 %s（支持: %s）", "This entry does not support this router's architecture %s (supported: %s)", "Эта запись не поддерживает архитектуру роутера %s (поддерживается: %s)"},
	"catalog_install_feed_log":          {"清单安装 %s（官方源包: %s）", "Catalog install %s (official feed packages: %s)", "Установка из каталога %s (пакеты официального репозитория: %s)"},
	"catalog_confirm_feed_required":     {"第三方源安装需要先查看将写入的 feed 配置并确认", "Third-party feed install requires reviewing and confirming the feed config to be written first", "Для установки из стороннего репозитория сначала просмотрите и подтвердите записываемую конфигурацию feed"},
	"catalog_feed_conf_differs":         {"已存在不同的 feed 配置 %s，未覆盖。现有内容:\n%s\n请手动核对后再处理", "A different feed config already exists at %s and was not overwritten. Current content:\n%s\nPlease review it manually before proceeding", "Уже существует другая конфигурация feed %s; она не перезаписана. Текущее содержимое:\n%s\nПроверьте её вручную, прежде чем продолжать"},
	"catalog_feed_conf_same":            {"feed 配置已存在且一致: %s", "Feed config already exists and matches: %s", "Конфигурация feed уже существует и совпадает: %s"},
	"catalog_feed_conf_written":         {"已写入 feed 配置 %s:\n%s", "Wrote feed config %s:\n%s", "Записана конфигурация feed %s:\n%s"},
	"catalog_install_thirdparty_log":    {"清单安装 %s（第三方源 %s，包: %s）", "Catalog install %s (third-party feed %s, packages: %s)", "Установка из каталога %s (сторонний репозиторий %s, пакеты: %s)"},
	"catalog_script_not_supported":      {"该条目为脚本/链接类，不支持一键安装: %s", "This entry is script/link type and does not support one-click install: %s", "Эта запись относится к типу «скрипт/ссылка» и не поддерживает установку в один клик: %s"},
}
