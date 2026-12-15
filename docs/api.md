# API warren

Подробности каждой функции — в godoc.

## 1. Принципы

1. **`context.Context` в каждом блокирующем вызове.** Контекст `Dial` ограничивает установку соединения (TCP, обмен ключами, аутентификацию, колбэки); на готовый клиент он не влияет. Контекст `Session.Start` живёт вместе с командой: отмена шлёт SIGKILL и закрывает сессию, как `exec.CommandContext`.
2. **Потоки — `io.Reader` / `io.Writer`.**
3. **Функциональные опции**, проверяемые в момент вызова `Dial`.
4. **Без глобального состояния.** Пакетные переменные есть только во `internal/bridge` (конвертеры, пишутся один раз при инициализации).
5. **Типизированные ошибки** через `errors.As` / `errors.Is`; текст — не API. Пароли и ответы на запросы никогда не попадают в ошибки и события.
6. **Типы x/crypto не видны снаружи.** Ключи, подписанты, методы аутентификации — непрозрачные обёртки. Отключить проверку ключа хоста нельзя.
7. **Безопасно по умолчанию:** профиль modern, строгая проверка known_hosts, strict KEX. Каждое ослабление явное и попадает в аудит-события.
8. **Горутины не утекают** (goleak в тестах `ssh`, `ssh/pool`, `ssh/terminal`, `ssh/forward`, `ssh/sftp`, `ssh/scp`).

## 2. Пакеты

| Пакет | Что внутри |
| --- | --- |
| `ssh` | `Dial`, `DialConfig`, `NewClient`, `Client`, `Session`, опции, ошибки |
| `ssh/keys` | `PublicKey`, `Signer`, `Certificate`; разбор ключей, `LoadIdentityFile` |
| `ssh/algo` | профили `Modern`, `Compat`, `FIPS`; `Without`, `Override`, `PreferHostKeys` |
| `ssh/auth` | `Password`, `PasswordCallback`, `KeyboardInteractive`, `PublicKeys`, `PublicKeysCallback`, `Agent`, `Certificate` |
| `ssh/auth/gssapi` | `Method` (gssapi-with-mic, Kerberos V5); отдельный пакет ради необязательных зависимостей |
| `ssh/hostkey` | `Verifier`, `KnownHosts` (+TOFU, хеширование), `Pinned`, `HostKeyError` |
| `ssh/agent` | `Dial` (Unix-сокет, pipe Win32-OpenSSH, Pageant), `DialAddr`, `NewKeyring` |
| `ssh/config` | разбор `ssh_config`, `Resolve(alias) *Host`, `Host.Algorithms(profile)` |
| `ssh/pool` | `Conn`: одно соединение с переподключением; сессии и туннели через него |
| `ssh/forward` | туннели -L, -R, -D (SOCKS5) по TCP и Unix-сокетам, лимиты, статистика |
| `ssh/sftp` | SFTP v3 с расширениями OpenSSH: `Client`, `File`, `Upload`/`Download` (докачка, SHA-256, прогресс), каталоги, `FS`, пути Windows |
| `ssh/scp` | SCP для хостов без SFTP: `Upload`, `Download`, проверка имён от сервера |
| `ssh/observe` | аудит-события, `Observer`, `Slog`, запись сессий `Asciicast` |
| `ssh/terminal` | PTY-сессии: `Open` (для GUI), `Run` (локальная консоль), `Modes`, `Resize` |
| `github.com/ramzes4rules/warren/vt` | **отдельный модуль**: headless VT-эмулятор `Screen` для превью, рендера записей и тестов |
| `github.com/ramzes4rules/warren/otel` | **отдельный модуль** (пакет `warrenotel`): метрики OpenTelemetry из событий `observe` |

## 3. Подключение

```go
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error)               // addr: host или host:port
func DialConfig(ctx context.Context, alias string, cfg *config.Config, opts ...Option) (*Client, error)
func NewClient(ctx context.Context, conn net.Conn, addr string, opts ...Option) (*Client, error) // поверх готового соединения
```

| Опция | Умолчание |
| --- | --- |
| `WithUser(name)` | текущий пользователь ОС |
| `WithAuth(methods...)` | нет; методы пробуются по порядку, повторный вызов добавляет |
| `WithHostKeys(v)` | `hostkey.DefaultKnownHosts()`, строго |
| `WithAlgorithms(p)` | `algo.Modern()` |
| `WithDialer(d)` | `net.Dialer` |
| `WithJump(hops...)` | нет; `Jump{Addr, Options}` — опции хопа поверх опций цели |
| `WithKeepalive(interval, maxMissed)` | выключено |
| `WithLimits(Limits{MaxChannels})` | без ограничений |
| `WithLogger(l)`, `WithObserver(o)` | ничего не пишется |
| `WithBannerHandler(f)` | баннер игнорируется |
| `WithClientVersion(v)` | `SSH-2.0-Go` |
| `WithAgentForwarding(a)` | выключено; каждая сессия запрашивает форвардинг |
| `WithPassphrasePrompt(f)` | (DialConfig) зашифрованные ключи вне агента пропускаются |
| `WithHostKeyPrompt(f)` | (DialConfig, `StrictHostKeyChecking ask`) неизвестный хост отклоняется |

### DialConfig

Применяет HostName, Port, User, IdentityFile/CertificateFile (`<key>-cert.pub` подхватывается), IdentityAgent, IdentitiesOnly, ProxyJump (каждый хоп разрешается через тот же конфиг, вложенные ProxyJump разворачиваются), UserKnownHostsFile/GlobalKnownHostsFile, StrictHostKeyChecking, HashKnownHosts, алгоритмы с модификаторами `+ - ^`, ServerAliveInterval/CountMax, ConnectTimeout, ForwardAgent, PreferredAuthentications. Опции вызывающего важнее конфига; методы из `WithAuth` идут после ключей конфига.

Отличия от OpenSSH (осознанные):
- `ProxyCommand` → `ErrProxyCommand` (команды не запускаются; есть `WithDialer`).
- `StrictHostKeyChecking no/off` принимает неизвестные хосты, но **никогда** не принимает сменившийся ключ.
- `Match exec` никогда не совпадает (команды не запускаются), фиксируется в `Config.Unsupported`.
- GSSAPI не включается из конфига автоматически: передайте `gssapi.Method()` в `WithAuth`.
- Алгоритмы, которых библиотека не реализует (sntrup761…), игнорируются; если конфиг добавляет устаревшие (`+ssh-rsa`), профиль становится compat только для них; FIPS-профиль конфиг не расширяет (ошибка).

## 4. Client и Session

```go
func (c *Client) NewSession(ctx context.Context) (*Session, error)
func (c *Client) Run(ctx context.Context, cmd string) ([]byte, error)          // stdout; ExitError несёт хвост stderr
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) // "tcp" (direct-tcpip) или "unix" (direct-streamlocal)
func (c *Client) Listen(ctx context.Context, network, addr string) (net.Listener, error)  // "tcp" (tcpip-forward) или "unix" (streamlocal-forward)
func (c *Client) ForwardAgent(a *agent.Agent) error
func (c *Client) Info() ConnInfo
func (c *Client) Wait() error              // nil после Close; ErrKeepaliveTimeout; io.EOF и т. п.
func (c *Client) Done() <-chan struct{}
func (c *Client) Close() error             // идемпотентен; закрывает и jump-соединения

type Session struct{ Stdin io.Reader; Stdout, Stderr io.Writer }
func (s *Session) StdinPipe() (io.WriteCloser, error) / StdoutPipe() (io.Reader, error) // вместо Stdin/Stdout: канал напрямую, без копирующей горутины
func (s *Session) Setenv(name, value string) error
func (s *Session) SendRequest(name string, wantReply bool, payload []byte) (bool, error) // запросы без своего метода
func (s *Session) RequestAgentForwarding() error
func (s *Session) Start(ctx, cmd) error / Shell(ctx) error / Subsystem(ctx, name) error
func (s *Session) Run(ctx, cmd) error / Output(ctx, cmd) ([]byte, error)
func (s *Session) Signal(sig Signal) error
func (s *Session) Wait() error
func (s *Session) Close() error
```

`ConnInfo`: адрес, удалённый адрес, пользователь, версии, session ID, профиль, согласованные KEX/ключ хоста/шифры/MAC, ключ хоста, список устаревших алгоритмов. PTY и TUI — пакет `ssh/terminal` (раздел 10).

## 5. Ошибки

| Ошибка | Когда |
| --- | --- |
| `*HostKeyError` (`ErrHostKey`) | ключ неизвестен (`Unknown`), сменился (`Want`), отозван (`Revoked`), сертификат не подошёл (`Err`) |
| `*AuthError` | `Tried`, `Remaining`, `Err` — ошибка колбэка (отмена запроса пароля и т. п.) |
| `*AlgorithmError` | нет общих алгоритмов: `Kind`, `Client`, `Server` |
| `ErrHandshake` | прочие сбои установки соединения (не SSH, обрыв) |
| `ErrFIPSProfile` | режим FIPS включён, а профиль не `algo.FIPS()` |
| `ErrProxyCommand` | в конфиге хоста `ProxyCommand` |
| `*ExitError` | ненулевой статус или сигнал (`Status = -1`), `Stderr` — хвост до 64 КиБ |
| `*ChannelOpenError` | сервер отказал в открытии канала: `Reason` (`Prohibited`, `ConnectionFailed`, …), `Message` |
| `ErrExitMissing`, `ErrClosed`, `ErrKeepaliveTimeout` | см. godoc |
| ошибка контекста | отмена/дедлайн `ctx` (через `errors.Is`) |

## 6. Профили алгоритмов

| Профиль | Обмен ключами | Шифры | MAC | Ключи хоста |
| --- | --- | --- | --- | --- |
| modern | mlkem768x25519, mlkem768nistp256, mlkem1024nistp384, curve25519, ecdh-nistp*, dh16/dh14-sha2, gex-sha256 | chacha20-poly1305, aes-gcm, aes-ctr | hmac-sha2-*-etm, hmac-sha2-* | ed25519, ecdsa, rsa-sha2, сертификаты, ML-DSA (Go 1.27) |
| compat | modern + dh14/dh1/gex-sha1 | + aes128-cbc, 3des-cbc | + hmac-sha1(-96) | + ssh-rsa |
| fips | mlkem768nistp256, mlkem1024nistp384, ecdh-nistp*, dh16/dh14-sha2 | **только aes-ctr** | hmac-sha2-*-etm, hmac-sha2-* | ecdsa, rsa-sha2, ed25519, сертификаты, ML-DSA |

- Профили фильтруются по возможностям сборки (при `GOFIPS140` форк отключает chacha20 и т. п.).
- `Override` переставляет и сужает списки только внутри своего профиля: FIPS-профиль не расширить.
- FIPS без AES-GCM: SSH использует GCM со счётчиковым nonce, модуль Go не предоставляет это как одобренный сервис (`fips140=only` → ошибка).
- PQ в FIPS — `mlkem768nistp256-sha256` / `mlkem1024nistp384-sha384` (RFC 10042), патч `patches/xssh/0001`; совместимость проверена с OpenSSH Fedora/RHEL.
- Зашифрованные ключи формата OpenSSH (bcrypt_pbkdf) в FIPS-режиме отклоняются (`keys.ErrNotFIPS`): используйте агент, HSM (`keys.NewSigner`) или незашифрованный ключ в защищённом хранилище.

## 7. Аутентификация

`auth.Method` — непрозрачное значение. Колбэки получают контекст `Dial`. Агент: `agent.Dial(ctx)` — `$SSH_AUTH_SOCK`; на Windows без него — `\\.\pipe\openssh-ssh-agent`, затем Pageant (WM_COPYDATA). Отмена контекста прерывает зависший агент.

GSSAPI (`ssh/auth/gssapi`): `Method(WithCredentials(...), WithSPN(...), WithKrb5Conf(...))`.

| Креды | Реализация |
| --- | --- |
| `CurrentUser()` (умолчание) | Windows: SSPI текущего входа; иначе ccache |
| `CCache(path)` | gokrb5, только `FILE:` (KCM/KEYRING → понятная ошибка) |
| `Password(user, realm, pw)` | gokrb5 (в `fips140=only` пароль ≥ 14 байт) |
| `Keytab(path, user, realm)` | gokrb5 |

Ограничения: только AES-энктайпы, без делегирования (ошибка при `WithDelegation(true)`), панику gokrb5 превращает в ошибку аутентификации. В `fips140=only` клиент запрашивает только энктайпы RFC 8009 (aes*-cts-hmac-sha2): HMAC-SHA1 модуль FIPS запрещает. MIT Kerberos и FreeIPA их выдают, Active Directory — нет (понятная ошибка). Имя пользователя для AD задаётся в том регистре, в каком оно хранится в домене, — gokrb5 не умеет каноникализацию (RFC 6806); билет из `kinit` (`CCache`) этого ограничения не имеет. Проверено с MIT KDC (и в FIPS-режиме), Samba AD DC и OpenSSH (стенды `gssapi`, `ad`).

## 8. Ключи хоста

`hostkey.Verifier` — интерфейс (можно реализовать своё хранилище). `KnownHosts`: хешированные имена, шаблоны, `@cert-authority`, `@revoked`, `WithTOFU` (вызывается только для неизвестных хостов, не для сменившихся ключей), `WithHashedHosts`, `Add`. Реализует `AlgorithmHinter`: алгоритмы известных ключей хоста ставятся первыми в предложение, как в OpenSSH. `Pinned("SHA256:…")` для сертификата хоста сравнивает сертифицированный ключ.

## 9. Пул соединений

`pool.New(dial, WithBackoff, WithMaxAttempts, WithOnConnect, WithEagerReconnect)`; `Client(ctx)` возвращает живое соединение или переподключается. `DialContext`, `Listen`, `NewSession` работают через текущее соединение (переподключаются при необходимости), поэтому `*pool.Conn` подходит туннелям из `ssh/forward` вместо `*ssh.Client`. Одновременные вызовы ждут одного дозвона. `Permanent(err)` — ключ хоста, аутентификация, алгоритмы, конфигурация: без повторов (неверный пароль не перебирается).

## 10. Терминал

```go
// GUI-эмулятор: приложение само рисует экран.
func terminal.Open(ctx, c *ssh.Client, opts ...Option) (*Terminal, error)
func (t *Terminal) Stdin() io.WriteCloser   // нажатия клавиш, вставка; после конца сессии — ErrClosed
func (t *Terminal) Stdout() io.Reader       // вывод как есть; EOF в конце сессии
func (t *Terminal) Resize(Size) error       // window-change, не чаще раза в 50 мс, последний размер выигрывает
func (t *Terminal) Signal(ssh.Signal) error
func (t *Terminal) RejectedEnv() []string   // что сервер не принял (AcceptEnv)
func (t *Terminal) Wait() error / Done() <-chan struct{} / Close() error

// Локальная консоль, как команда ssh.
func terminal.Run(ctx, c *ssh.Client, opts ...Option) error
```

| Опция | Умолчание |
| --- | --- |
| `WithTerm(t)` | `xterm-256color`; `Run` — локальный `$TERM` |
| `WithSize(Size{Cols, Rows, WidthPx, HeightPx})` | 80×24; `Run` — размер консоли |
| `WithModes(m)` | `DefaultModes()`: как `stty sane` + **IUTF8**, скорость 38400 |
| `WithEnv(map)` | поверх `DefaultEnv()`: LANG/LC_* из окружения, если это UTF-8, иначе `LANG=C.UTF-8`; `COLORTERM=truecolor`. Пустое значение убирает переменную |
| `WithCommand(cmd)` | login shell |
| `WithRecorder(r)` | нет; `observe.NewAsciicast(w, opts)` пишет asciicast v2 |
| `WithStdio(in, out)` | (Open) свои потоки вместо каналов |
| `WithConsole(in, out)` | (Run) `os.Stdin`, `os.Stdout` |

- Поток байтов не трогается и не буферизуется построчно: альтернативный экран, мышь SGR, bracketed paste, OSC 52 — дело эмулятора (тест на все 256 значений байта и типичные последовательности).
- `Run`: raw-режим (Unix — x/term; Windows — `ENABLE_VIRTUAL_TERMINAL_INPUT/PROCESSING`, кодовые страницы UTF-8, ввод через `ReadConsoleW`), восстанавливается при любом выходе, в том числе при панике и SIGHUP/SIGTERM (`ErrInterrupted`). Ресайз: SIGWINCH; на Windows — `WINDOW_BUFFER_SIZE_EVENT` и опрос раз в 250 мс (Windows Terminal шлёт событие не всегда). Чтение консоли отменяемое: после `Run` не остаётся горутины, «съедающей» следующее нажатие.
- Запись: ввод (`"i"`) по умолчанию **не пишется** — в нём пароли, набранные в приглашениях; включается `RecordInput`.
- Сервер может ответить на `env` успехом и проигнорировать (Dropbear): `RejectedEnv` видит только явные отказы.

### Модуль vt

`vt.New(cols, rows, vt.WithReplies(term.Stdin()))` — экран, `Write` (вывод сессии), `Resize`, `Lines`/`Text`, `Cell(x, y)`, `Cursor`, `AltScreen`. Ответы на запросы терминала (DA, позиция курсора) уходят в `WithReplies`: vim и tmux их ждут. Эмуляция — `charm.land/cvt`.

## 11. Туннели

```go
func forward.Local(ctx, d Dialer, listen, target Endpoint, opts...) (*Forward, error)    // ssh -L
func forward.Remote(ctx, l Listener, listen, target Endpoint, opts...) (*Forward, error) // ssh -R
func forward.Dynamic(ctx, d Dialer, listen Endpoint, opts...) (*Forward, error)          // ssh -D, SOCKS5
func forward.RemoteDynamic(ctx, l Listener, listen Endpoint, opts...) (*Forward, error)  // ssh -R port (SOCKS на этой стороне)
func forward.ParseLocal(spec) / ParseRemote(spec) / ParseDynamic(spec)                  // синтаксис -L/-R/-D и ssh_config
func (f *Forward) Addr() net.Addr / Stats() Stats / Wait() error / Done() / Close() error
```

- `Endpoint` — `forward.TCP("host:port")` или `forward.Unix(path)`. Unix-сокеты на сервере — расширение OpenSSH (Dropbear и Win32-OpenSSH отказывают).
- `Dialer`/`Listener` — `*ssh.Client` или `*pool.Conn`. С клиентом туннель останавливается вместе с соединением (`Wait` → `ErrClosed`); с пулом новые соединения идут через новое SSH-соединение, а удалённый слушатель поднимается заново с backoff (`WithRelistenBackoff`).
- Опции: `WithMaxConns` (сверх лимита — ждут в backlog слушателя), `WithIdleTimeout` (`ErrIdleTimeout`), `WithDialTimeout` (30 с; включает SOCKS-рукопожатие), `WithObserver`, `WithLocalDialer` (как -R достаёт цели на этой стороне).
- SOCKS5: только CONNECT без аутентификации (как `ssh -D`); имена разрешает сервер; ошибки сервера переводятся в коды ответа (refused, not allowed, host unreachable…). SOCKS4 не поддерживается.
- Поток: полузакрытие (`CloseWrite`) в обе стороны; управление потоком сквозное через окно канала. `Close` закрывает и активные соединения.
- `Client.Listen` никогда не блокирует SSH-соединение: входящие соединения сверх `ListenBacklog` (128) или без свободного слота `MaxChannels` отклоняются (`resource shortage`), а не ждут.

## 12. SFTP и SCP

```go
func sftp.NewClient(ctx, s SessionOpener, opts...) (*Client, error) // подсистема "sftp"; *ssh.Client или *pool.Conn
func sftp.NewClientPipe(ctx, r io.Reader, w io.WriteCloser, opts...) (*Client, error)

// Пути: Stat, Lstat, SetStat, LSetStat, Chmod, Chown, Chtimes, Truncate, Remove, RemoveDir,
// RemoveAll, Mkdir, MkdirAll, Rename, PosixRename, Link, Symlink, ReadLink, RealPath,
// ExpandPath, HomeDir, Getwd, ReadDir, StatVFS, UsersGroups, CopyFile — все с ctx.
func (c *Client) Open / Create / OpenFile(ctx, path, flag, perm) (*File, error)
func (c *Client) Upload(ctx, local, remote, opts...) (*Result, error)       // и Download
func (c *Client) UploadDir(ctx, local, remote, opts...) (*Result, error)    // и DownloadDir
func (c *Client) FS(ctx, root) fs.FS
func (c *Client) Extensions() / HasExtension(name) / Limits() / Done() / Close()

func scp.Upload(ctx, s SessionOpener, local, remote, opts...) (*Result, error) // и Download
```

- **Конвейер:** куски по limits@openssh.com (255 КиБ у OpenSSH, иначе 32 КиБ), до 64 запросов в полёте (`WithConcurrency`, `WithChunkSize`); `*Client` безопасен для параллельного использования. Не ниже `sftp` из OpenSSH на 1 Гбит/с (`make interop-bench`).
- **`File`** ведёт себя как `*os.File`: `Read`/`Write`/`ReadAt`/`WriteAt`/`Seek`, `ReadFrom`/`WriteTo` (быстрый `io.Copy`), `Stat`, `SetStat`, `Truncate`, `Chmod`, `Chown`, `Chtimes`, `Sync` (fsync@openssh.com), `StatVFS`, `CopyData` (копирование на сервере). Методы без ctx — исключение из принципа 1 ради io-интерфейсов; их прерывает `Close` клиента.
- **Передачи:** `WithResume` (дописать недостающее, как reput/reget), `WithVerify(VerifyAuto|VerifyReadBack)` (SHA-256: `sha256sum` на сервере или чтение обратно; `*ChecksumError`), `WithPreserve` (права и mtime), `WithProgress`, `WithFollowSymlinks` (каталоги). Каталоги пишутся через `os.Root`; что не скопировано — в `Result.Skipped`.
- **Ошибки:** `*StatusError{Code, Msg}` внутри `*fs.PathError`; работают `errors.Is` с `fs.ErrNotExist`, `fs.ErrPermission`, `fs.ErrExist`, `errors.ErrUnsupported` (в том числе для расширения, которого сервер не объявил). `ErrClosed` — клиент или соединение закрыты.
- **Пути:** удалённые пути всегда через `/`. Win32-OpenSSH показывает диски как `/C:/…`: `FromWindows`, `Clean`, `Join`, `Dir`, `Base`, `VolumeName`, `IsAbs` считают корнем `/C:` и `//server/share`.
- **SCP:** `WithRecursive`, `WithPreserve`, `WithProgress`, `WithCommand`, `WithWindowsServer` (кавычки cmd.exe). Имена от сервера — один безопасный элемент пути, запись через `os.Root`, принимается только запрошенная запись; нарушение — `*ProtocolError`, ошибка удалённого scp — `*RemoteError`.

## 13. Наблюдаемость

События `observe`: `HostKeyEvent`, `AuthEvent`, `ConnectEvent`, `LegacyAlgorithmEvent`, `DisconnectEvent`, `ForwardEvent` (туннель слушает / не смог переподняться / остановлен), `ForwardConnEvent` (соединение туннеля открыто / закрыто, байты, длительность, ошибка). `observe.Slog(logger)` пишет их в slog (сбои и устаревшие алгоритмы — Warn, соединения туннелей — Debug).

OpenTelemetry — модуль `github.com/ramzes4rules/warren/otel`: `warrenotel.Observer(meterProvider)` превращает события в метрики `warren.ssh.connections`, `warren.ssh.connections.active`, `warren.ssh.handshake.duration`, `warren.forward.connections`, `warren.forward.connections.active`, `warren.forward.bytes`, `warren.forward.connection.duration`, `warren.forward.errors` (атрибуты — в godoc; адреса целей в атрибуты не попадают).

## 14. Параллелизм и версии

- `*Client` безопасен для параллельного использования; `*Session` — нет (кроме `Signal`). `*sftp.Client` и `*sftp.File` безопасны.
- SemVer; `apidiff` в CI сравнивает с предыдущим тегом; с v1.0 несовместимые изменения ломают сборку и релиз. Экспериментальное — в пакетах `github.com/ramzes4rules/warren/x/…`, вне гарантий; на момент заморозки таких нет.
- Поведение по умолчанию (списки алгоритмов профилей, лимиты) может меняться в минорных версиях ради безопасности; это не считается несовместимостью API.
- Go ≥ 1.27.5 (исправление GO-2026-7038); поддерживаются две последние версии.

## 15. Вне рамок

Собственный SSH- и SFTP-сервер, GUI, `ProxyCommand`, SFTP версий 4–6 (их не говорит ни один целевой сервер).
