# edav

edav 是运行在 Cloudflare Pages Functions 和 D1 上的单账号 WebDAV 服务，适合存放个人文件和软件配置。支持文件去重、版本回滚、回收站和独占写锁。

## 首次部署

1. 用 Git 仓库创建 Cloudflare Pages 项目。构建命令留空，根目录和输出目录用默认的仓库根目录，无需选择子目录。
2. 在 Pages 生产环境绑定空的 D1 数据库 `edav`，变量名也填 `edav`。修改绑定后重新部署。请勿将生产数据库绑定到预览环境。
3. 用浏览器打开生产站点首页一次。首页会在 D1 的 `setup` 表中生成一条记录，网页不会显示链接。
4. 打开 Cloudflare D1 中绑定的数据库，复制 `setup` 表里 `link` 列的完整链接（含 `#` 后的内容），确认域名属于自己的站点，再用浏览器打开。也可以在 D1 控制台执行下面的查询。

   ```sql
   SELECT link FROM setup;
   ```

5. 打开链接即创建 `admin` 账号，并在同一笔事务中删除链接记录。请立即保存页面显示的 32 位随机密码。将 WebDAV 地址、用户名和密码填入客户端（HTTP Basic Auth）。使用自定义域名时，地址填 `https://<域名>/dav/`。

**任何拿到有效链接的人都能先行创建账号，请勿分享。** 链接有效期为 24 小时，重复访问首页不会更换有效链接。过期后刷新首页，再到 D1 获取新链接。账号创建后不再生成链接，重新部署也不会重置账号。

已有部署可以继续使用旧绑定名 `DB`。两个绑定同时存在时优先使用 `edav`。旧版构建日志中的链接不适用于新版初始化流程。

密码只在当前页面显示，刷新或离开后无法再次查看。如果网络中断，请保持页面打开，先保存本次密码，再点击“重新确认”。服务端在请求期间会接触密码和文件明文。密码通过 PBKDF2-SHA256 派生密钥，用于加密主密钥。改密无需重写文件，遗失密码则无法解密数据。

D1 中的文件内容、路径、自定义属性和锁的路径及所有者信息均加密保存。用户名、大小、时间、关联标识和锁令牌等元数据可见。

## 油猴备份

在 Tampermonkey 的「实用工具」中选择 WebDAV，地址填 `https://<域名>/dav/`，用户名填 `admin`，密码填初始化时保存的密码。点击「导出」后，可在「显示备份」中查看和导入 ZIP 文件。油猴会自动创建 `Tampermonkey/` 目录，地址里无需再加这一层。

从 Chrome、Edge 或 Opera 商店安装的[官方油猴](https://www.tampermonkey.net/faq.php?locale=en&q=Q406)可直接使用，包括 Chrome 和 Edge 的 Beta 版。在 Brave、Vivaldi 等浏览器中使用 Chrome 商店版也无需额外配置。

### Firefox、Safari 和其他扩展

Firefox 和 Safari 的扩展标识随安装环境变化。如果备份时报 `Cross-origin write rejected`，可单独授权该扩展。

1. 从油猴管理面板地址栏复制扩展来源，只保留协议和标识，例如 `moz-extension://<UUID>` 或 `safari-web-extension://<UUID>`。也可在开发者工具的网络面板中查看备份请求的 `Origin`。
2. 在 Cloudflare Pages 生产环境添加文本变量 `DAV_EXTENSION_ORIGINS`，填入实际来源后重新部署。多个来源用英文逗号分隔。其他 Chromium 扩展可填写 `chrome-extension://<扩展 ID>`。
3. 重新安装扩展或更换浏览器配置后，核对标识并移除旧来源。

只添加信任的扩展。该变量不接受网页地址、路径或通配符。授权仅适用于 WebDAV，仍须使用账号密码。管理 API 继续拒绝跨域写入。

## 容量设置

| 可选环境变量 | 默认值 | 含义 |
| --- | ---: | --- |
| `MAX_FILE_BYTES` | 10000000 | 单文件上限，最高 25000000 字节 |
| `MIN_FILE_BYTES` | 0 | 单文件下限。设为正数会影响依赖空文件的客户端 |
| `MAX_TOTAL_BYTES` | 400000000 | 当前未删除文件的逻辑总字节数 |
| `MAX_FILES` | 10000 | 当前未删除文件的数量，不含目录 |

上传、复制、回滚和回收站恢复都会检查配额。文件超过 1000000 字节后分块保存，相同内容可复用数据块。历史、回收站和索引仍会占用 D1 空间，实际用量与逻辑配额不同。

## WebDAV 行为

- `OPTIONS`、`GET`、`HEAD`、`PUT`、`MKCOL`、`DELETE`、`COPY` 和 `MOVE` 支持常用文件操作。`COPY` 支持 `Depth: 0` 仅复制目录自身。`MOVE` 与 `DELETE` 递归处理目录。`Overwrite: F` 可防止覆盖已有目标。
- 使用 `ETag`、`If-Match` 和 `If-None-Match` 进行条件读写。下载支持单段 `Range` 和 `If-Range`，上传仅支持完整文件。并发冲突会自动重试，持续冲突返回 409，条件不满足返回 412。
- `PROPFIND` 支持 `Depth: 0` 和 `1`（默认），`infinity` 返回 403。根目录可查询配额。`PROPPATCH` 可设置和删除自定义 XML 属性。修改内置只读属性时，整批修改均不生效，具体结果见 207 响应中的 `propstat`。
- `LOCK` 支持独占写锁，深度为 `0` 或 `infinity`，最长 3600 秒。新建锁须发送 `DAV:lockinfo` XML，对不存在的路径加锁会创建空文件。续锁的请求体须为空。受锁保护的写入和续锁须带 `If: (<锁令牌>)`，`UNLOCK` 须带 `Lock-Token: <锁令牌>`。缺少写锁令牌时返回 423。

## 管理 API

除以下两个初始化接口外均使用与 WebDAV 相同的 Basic Auth。JSON 和 DAV XML 请求体上限为 64 KiB。管理接口中的路径从根目录开始，不含 `/dav` 前缀，查询参数按 URL 编码。

成功时返回包含 `"ok": true` 的 JSON 对象。认证失败返回 `401`，参数错误返回 `400`，配额不足返回 `507`。接口返回的 JSON 错误信息位于 `error` 字段。

| 接口 | 请求与结果 |
| --- | --- |
| `POST /api/setup` | 首页自动调用，首次访问或链接过期时在 D1 写入链接，只返回 `ok` 和 `initialized` |
| `POST /api/bootstrap` | 由初始化页面自动调用。链接无效时返回 `403`，已过期返回 `410`，账号已存在返回 `409` |
| `POST /api/password` | `{"newPassword":"<至少16个字符的新随机密码>"}`，成功后请同步更新客户端密码 |
| `GET /api/trash` | 列出已删除条目，`available` 表示数据块是否仍在 |
| `POST /api/trash/restore` | `{"path":"/notes","recursive":true}`，递归时仅恢复同次删除的成员 |
| `GET /api/versions?path=/a.txt` | 按时间倒序返回版本，`chainValid` 表示现存版本记录的哈希链校验结果 |
| `POST /api/versions/restore` | `{"path":"/a.txt","versionId":1}`，校验版本链后恢复内容并追加新版本 |
| `POST /api/gc` | 可省略请求体。默认参数为 `{"dryRun":true,"graceDays":7,"keepVersions":10,"trashDays":30}` |

版本按路径记录。复制和移动会给目标文件追加版本，旧路径保留原有历史。重新创建同名文件会替换该路径的回收站条目。恢复前须确保父目录存在，已清理的数据无法恢复。

垃圾回收默认只预览，`dryRun` 必须显式设为布尔值 `false` 才会删除。当前文件、保留期内的回收站文件、每个路径最近 `keepVersions` 个版本以及它们的分块都会保留。即使路径已删除，版本保留规则仍然适用。宽限期按数据块创建时间计算。清理只移除数据块，历史记录和回收站条目仍可查询。
