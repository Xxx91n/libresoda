# 移植对照与进度（PORTING）

## 上游版本

| 项 | 值 |
| --- | --- |
| 上游仓库 | <https://github.com/guohuiyuan/music-lib> |
| 快照日期 | 2026-09-14 |
| 依赖版本 | `github.com/guohuiyuan/music-lib v1.1.1-0.20260828151741-02402db9ef9d` |
| 许可证 | AGPL-3.0 |
| 上游副本 | 独立 clone `guohuiyuan/music-lib`；不要把上游源码复制进本仓库 |

## 文件级对照

| 上游 | 行数 | Rust | 状态 |
| --- | --- | --- | --- |
| `soda/soda.go` | 1701 | `soda/{mod,types,link,quality,track}.rs` | ✅ 已完成（除登录相关私有工具） |
| `soda/search.go` | 106 | `soda/search.rs` | ✅ |
| `soda/song.go` | 57 | `soda/song.rs` | ✅ |
| `soda/album.go` | 98 | `soda/album.rs` | ✅ |
| `soda/playlist.go` | 110 | `soda/playlist.rs` | ✅ |
| `soda/lyric.go` | 32 | `soda/lyric.rs` | ✅ |
| `soda/download.go` | 237 | `soda/download.rs` | ✅ |
| `soda/account.go` | 45 | `soda/account.rs` | ✅ |
| `soda/user_playlist.go` | 204 | `soda/user_playlist.rs` | ✅ |
| `soda/crypto.go` | 385 | `soda/crypto.rs` | ✅ |
| `soda/login.go` | 1462 | `soda/qr_login.rs`、`soda/browser.rs` | ⚠️ 部分（二维码创建/轮询、会话持久化、限流冷却、Cookie 收集已完成；MFA 提交链路、passport 抓包回填、轮询退避状态机未移植，见下文「未移植项」） |
| `model/song.go`、`model/login.go` | — | `model.rs` | ✅（按需抽取） |
| `utils/request.go` | — | `http.rs` | ✅（`Get`/`Post`/`WithHeader` 语义） |

## 函数级对照（关键项）

| 上游函数 | Rust |
| --- | --- |
| `DecryptAudio` / `extractKey` / `decryptSpadeInner` | `crypto::{decrypt_audio, extract_key, decrypt_spade_inner}` |
| （上游无对应）| `crypto::{decrypt_stream, decrypt_stream_with_auth}`：边读边解边写，输出与 `decrypt_audio*` 逐字节一致，峰值内存从「2×整曲」降到「单样本」 |
| （上游无对应）| `http::get_reader`：返回流式读取器，供整曲下载使用（上游 `utils.Get` 总是整块读入） |
| （上游无对应）| `http::get_raw`：一次 GET 把状态码、响应头、流式读取器一并交回，**4xx/5xx 不当错误**（ureq 2.x 没有这种开关，靠匹配它的 `Error::Status` 变体，响应头就随那个变体回来）。`pub(crate)`，只给下面的取数层用 |
| （上游无对应）| `resume::{parse_content_range, decide_resume_action}`：断点续传的纯判断（本地字节 + 记录 + 这次响应 → 动作）。`pub(crate)` 不对外，因为公开它等于承诺判断规则（铁律 2 的例外）；实现票 [`#5`](https://github.com/sodahub-org/libresoda/issues/5)，口径票 [`#2`](https://github.com/sodahub-org/libresoda/issues/2)；判据与可见性的备注见下文「与上游的实现差异」 |
| （上游无对应）| `fetch::fetch_range`：断点续传的取数层 —— 对指定偏移发一次 `Range: bytes={offset}-`，交回状态码、`Content-Range` 解析结果、`ETag` 原值与未读的响应体；**不含判断逻辑**。`pub(crate)`（它交回的就是 `resume` 那个不外见的类型）；实现票 [`#6`](https://github.com/sodahub-org/libresoda/issues/6)，上级 [`#2`](https://github.com/sodahub-org/libresoda/issues/2)；可见性口径见下文「与上游的实现差异」 |
| （上游无对应）| `part_record::{StagedPaths, staged_paths, PartRecord, StagedPart, write_record, load_record, discard_parts, purge_expired_parts, etag_matches, key_fingerprint}`：`.part` 与它的记录文件 `{目标}.part.meta` 的命名规则、原子写、读回时的一起作废、7 天清扫。`pub(crate)` 的理由是它对外承诺的是**落盘格式**（四样字段），不是 `resume` 那种判断规则；实现票 [`#7`](https://github.com/sodahub-org/libresoda/issues/7)，口径票 [`#2`](https://github.com/sodahub-org/libresoda/issues/2)，字段、判龄与「什么位置不许删」的取舍见下文「断点续传的记录文件」 |
| （上游无对应）| `staged::{download_staged_to_file, DownloadStrategy, StagedDownload}`：可续传的暂存下载主路径 —— 把加密字节写进 `{目标}.part`，接得上就追加、协议退回整份就清空重写，全部读写在 `{目标}.part.lock` 那把不等待的独占锁下；下完之后在同一把锁里解密、改名到位、作废暂存对。`DownloadStrategy::{Legacy, Resumable}` 是同一套实现上的两种行为（#10）：旧策略不续传、只发一次整份请求、取流成功后失败即删本次暂存（取流失败不动作废前已有的暂存）。`pub(crate)`：对外入口是 `download` 的三个公开函数，这里交回的 `StagedDownload` 是 `DownloadReport` 的内部件；实现票 [`#8`](https://github.com/sodahub-org/libresoda/issues/8)、[`#9`](https://github.com/sodahub-org/libresoda/issues/9)、[`#10`](https://github.com/sodahub-org/libresoda/issues/10)，口径票 [`#2`](https://github.com/sodahub-org/libresoda/issues/2)，锁、处置表与请求次数见下文「断点续传的暂存下载主路径」 |
| （上游无对应）| `download::{download_resumable, DownloadReport}`：可续传下载的公开入口 —— 一次调用完成「解析流 → 暂存加密字节 → 解密 → 改名到位」，交回五个传输事实（`resumed_from` / `transferred` / `on_disk` / `total_len` / `status`）与本次实际使用的流信息（`stream_info`，#55），结果结构标为 `#[non_exhaustive]`。旧 `download` / `download_with_info` 在 #10 之后也走同一条实现（`Legacy` 策略），函数体只做参数转调。实现票 [`#9`](https://github.com/sodahub-org/libresoda/issues/9)、[`#10`](https://github.com/sodahub-org/libresoda/issues/10)、[`#55`](https://github.com/sodahub-org/libresoda/issues/55)，上级 [`#2`](https://github.com/sodahub-org/libresoda/issues/2)；解密、失败处置、可见性与删除计划见下文「断点续传的解密与详细结果」「旧下载函数的转调与策略枚举」 |
| `findBox` / `findBoxDeep` / `parseStsz` / `parseSenc` | `crypto::{find_box, find_box_deep, parse_stsz, parse_senc}` |
| `decryptSencSample` / `encryptedSampleOriginalFormat` | `crypto::{decrypt_senc_sample, encrypted_sample_original_format}` |
| `sodaQualityRank` / `sodaBetterStreamCandidate` | `quality::{quality_rank, better_stream_candidate}` |
| `sodaDownloadInfoIsPreview` / `sodaDownloadInfoIsLossless` | `quality::{is_preview, is_lossless}` |
| `sodaBestTrackPlayInfo` / `sodaBestPlayerInfo` | `quality::{best_track_play_info, best_player_info}` |
| `sodaBestFromVideoModel` 及其递归辅助 | `track::{best_from_video_model, collect_video_model_entries}` |
| `sodaBuildSongFromTrack` / `applySodaDownloadInfo` | `track::{build_song_from_track, apply_download_info}` |
| `resolveDownloadInfo`（VIP/试听/无损判定） | `download::resolve_download_info` |
| `GetDownloadInfo` / `GetDownloadURL` / `Download` | `download::{get_download_info, get_download_url, download}` |
| `sodaAndroidSearchURL` / `sodaAndroidSearchParams` | `search::{android_search_url, android_search_params}` |
| `fetchAlbumDetail` / `parseSodaShareAlbumPage` | `album::{fetch_album_detail, parse_share_album_page}` |
| `extractSodaJSONBlock` | `album::extract_json_block` |
| `fetchPlaylistDetail(Paged/Page/Web)` | `playlist::{fetch_playlist_detail_paged, fetch_playlist_detail_page, fetch_playlist_detail_web}` |
| `sodaBuildPlaylistFromUserItem` | `playlist::build_playlist_from_user_item` |
| `parseSodaLyric` | `lyric::parse_soda_lyric` |
| `IsVipAccount` | `account::is_vip_account` |
| `CreateQRLogin` / `CheckQRLogin` | `qr_login::{create_qr, check_qr}`（+ `Soda::create_qr_login` / `check_qr_login`） |
| `sodaCheckQRConnect(WithState)` / `sodaQRConnectResult` | `qr_login::check_qr`（轮询与结果组装合并在一个函数里） |
| `sodaQRPollAllowed` / `sodaQRPollBackoff` | `qr_login`：只有「冷却时间戳 + 最小间隔 + 复用上次结果」，没有上游的 backoff/forget 状态机 |
| `mergeSodaCookies` / `sodaCookiesHaveSession` | `qr_login::{merge_cookies, …}`（会话 Cookie 判定内联在 `check_qr` 里） |
| `sodaQRCodeImageURL` | `qr_login::official_scan_url`（**原样**返回服务端 `qrcode_index_url`；上游那层 `light/invoke/scan_login` 改写实测会把确认卡死） |
| `sodaSendCode` / `sodaVerifyUpSMS` / `sodaValidateCode` | ⛔ 未移植（`error_code=2046` 只回 `need_second_verify` 标志） |
| `sodaMFARequiredResult` / `extractSodaMFA*` / `collectSodaVerifyParams` | ⛔ 未移植 |
| `sodaLoadCapturedParams` / `applySodaCaptured*` / `sodaCaptureFilePath` | ⛔ 未移植（`signature::CapturedSignature` 只是把抓到的 `msToken`/`a_bogus`/头原样回填，不做 passport 查询参数回填） |
| `postSodaPassport(WithCookie)` / `sodaEncodePassportForm` / `sodaEncodeOrderedForm` | `qr_login::request_passport`（表单用 `util::Params` 编码，未做上游的 ordered-form 特化） |
| `sodaQRPollAllowed` / `sodaThrottledResult` / `sodaQRConnectErrorMessage` / `buildSodaPassport*` | ⛔ 未移植（错误文案与公共参数是就地拼的，没有独立函数） |
| `sodaExtractTrackIDFromText` / `sodaExtractPlaylistIDFromText` / `sodaExtractAlbumID` | `link::{extract_track_id, extract_playlist_id, extract_album_id}` |

## 测试对照

| 上游测试 | Rust 测试 |
| --- | --- |
| `soda/soda_test.go`：`TestSodaExtractTrackIDFromText` 等 | `tests/offline_tests.rs`（同名 test fn） |
| `soda/soda_test.go`：音质择优 4 例 | `tests/offline_tests.rs::best_player_info_*` / `quality_rank_orders_known_tiers` |
| `soda/search_test.go` | `tests/offline_tests.rs::android_search_url_uses_android_params` / `build_image_url_*` |
| `soda_vip_test.go`（需 Cookie + 网络） | `tests/network_tests.rs::{vip_account_probe_online, vip_lossless_download_and_decrypt_online}` |
| `soda_user_playlist_test.go`（需 Cookie） | `tests/network_tests.rs::user_playlists_online` |
| `soda/login_test.go`（13 例） | ⚠️ 仅 `tests/qr_login_tests.rs`（4 例：MD5 向量、base64url、扫码 URL 形状）；限流退避、MFA 字段提取、表单形状用例未移植 |
| `soda/login_debug_test.go`（调试入口 `TestSodaQRLoginDebug`） | `tests/network_tests.rs::qr_login_debug`（`SODA_QR_DEBUG=1` 触发） |
| 上游没有的离线路径 | `tests/crypto_tests.rs`：合成 MP4 的加密→解密往返、spade 密钥往返；票 #42 另补多轨 MP4（`stco` 与 `co64` 各走一遍，覆盖单音轨、交错样本、多条 `stsc`/多样本 chunk、文字轨透传、截断报错、mdat 有未覆盖字节时报错，以及 `senc` 少条目、`stsc`/`stco` 只缺一半或对不上、声明条目数大于实际条目、样本铺满后还有多余 chunk 时的拒绝；`table_sample_locations` 与 `parse_stsz_layout` 的边界另有库内单测）；票 #44 再补计划上限拒绝（4M 定长声明、跨轨累计超 1M）与十万样本放行、`MAX_PLAN_SAMPLES`/`table_entry_count` 边界单测；票 #45 再补多 mdat（音频在第一个、文字在第二个，同轨样本拆两个 mdat，多条 `stsc`/多样本 chunk，三个 mdat，64 位加长头 mdat，中间夹 `free` box，moov 排在 mdat 之后走兜底，`stco`/`co64` 各走一遍；第二个 mdat 留未覆盖字节、样本指进 mdat 头或 free box、多 mdat 缺表（含第二个 mdat 空载荷）、第二个 mdat 截断、64 位头且 moov 后置或 moov 前有 64 位头 box 时的拒绝、尾部 size-0 mdat 的透传与样本指进它的拒绝、尾部 0 字节样本的接受、尾部不完整 box 头的透传，断到错误文案）；票 #49 再补单测与用例：库内单测覆盖惰性游标与全量展开逐条对照、`senc` 计数与逐条解析一致、惰性尺寸表与 `parse_stsz` 一致；文件级用例覆盖 chunk 乱序（`decrypt_handles_out_of_order_chunk_offsets`）。峰值分配用例单独放 `tests/crypto_plan_memory_tests.rs` |
| 上游没有的客户端能力 | 库内单测（`src/soda/{feed,collection,playlist_edit,playback,artist,media_ref,quality,resume,part_record}.rs` 的 `#[cfg(test)]`）+ `tests/signature_tests.rs`（签名器/token）+ `tests/app_credentials_tests.rs`（抓包凭证） |
| （上游无对应）| `src/soda/fetch.rs` 的 `#[cfg(test)]`：本地 `TcpListener` 假服务器逐个形态回（`206` 带区间 / 忽略范围回 `200` / `416` 带与不带 `bytes */N` / `503` / 读不懂的范围头 / 同名头写两行 / 非 UTF-8 头值 / 弱 `ETag` / 偏移取 `u64::MAX` / 调用方的头透传与 `Range` 覆盖），按形态断到该断的那部分事实（三项不必每条都断满：弱 `ETag` 那条只看 `ETag`，`416` 不带范围头那条不读响应体），按偏移取数那几条还断言 `Range` 真上了线。不引 mock 库；取数层是 `pub(crate)`，所以用例落在模块内 |
| （上游无对应）| `src/soda/staged_tests.rs`：#8 的端到端用例，同样用本地 `TcpListener` 手写假流服务器（不引 mock 库）。按 #2 的三种形态各有用例（`206` 追加、忽略范围的 `200` 退回整份、`416` 判已完成 / 判作废），再补上「不能用来续传」的其余形态（`206` 没带范围头、`416` 没带总长头、`416` 带的是闭区间、密钥指纹不符、起点不吻合）。断言只落在外部可见的东西上：`.part` 的字节（四处与一次性整份下载**逐字节**对比 —— 另起一个只回 `200` 整份的服务器、走 `http::get_reader` 拿回来的那串；其余用例与同一份 fixture 比）、`.part` 与 `.part.meta` 这对暂存在每一档失败下的去留（保留：鉴权失败、`5xx`、表里没点名的 `4xx`（429/418）、连不上、被封顶的 `206`、声明了长度却只给一半的 `200`；删除：`404`/`410`、交付字节与这次区间不符 —— 多给与少给两格都试）、交回的五个事实、错误文本、线上真的发了几次什么请求（「一次调用最多两次」与「断流/连不上不自己重试」都是数出来的：后者靠一个每接受一个连接就记一次、答话前先丢掉连接的假服务器）。并发那一组三条，机制各不一样：手持锁句柄（撞锁立刻报错、一个请求都不发出去）、整份应答前先卡住的服务器（两路并发时产出仍然正确）、正文分两段发的服务器（`.part` 开在下载手里那段时间：锁文件确实被占着，而 `.part` 本身读得动也锁得上 —— #2 规定不锁数据文件；Linux 的 flock 是建议锁，只断「读得动」在这一档没有牙）。撞锁那两条把调用放进带 `recv_timeout` 的线程里：库里一旦改成等锁，用例是超时失败而不是永远卡住。**#8 那一批不在 `tests/` 里**：#2 说「端到端测试放新的集成测试文件」，而 `tests/` 只够得着公开 API，#8 的入口当时还是 `pub(crate)` —— 为测试把它做成 `pub` 是反模式（也违反铁律 2），所以那批用例放在 `soda` 这一层的兄弟模块里，只能看见 `pub(crate)`。对外入口落地后（#9），`tests/` 那份由下一行补上 |
| （上游无对应）| `src/soda/fetch.rs::range_probe`：#9 的真机探针（`#[ignore]`，不进 CI）。放在库内是因为要 `pub(crate)` 的 `fetch_range` 交回状态码/范围头；用 `SODA_COOKIE` + `SODA_TRACK_ID` 或 `SODA_KEYWORD` 驱动，输出只有状态码与布尔事实（不印 URL / Cookie / track id / 体积）。2026-10-30 在 WSL 跑过一次，结论与单点局限记在「断点续传的取数层」一节 |
| （上游无对应）| `tests/download_resumable_tests.rs`：#9 的端到端用例，只走公开 API。假服务器同样用本地 `TcpListener` 手写；断言落在成品字节、暂存 / 记录 / `.dec.tmp` 的去留、`DownloadReport` 的五个传输事实与 `stream_info`（#55：报告里的 URL 就用例里那条真被服务器接到的流地址，续传 / 退回整份（含重发形态）/ 416 只重做解密 / 明文五条路径各断一次）、错误类别与线上真发出的请求。与 `staged_tests.rs` 互补：那里钉下载层，这里钉「一次调用 → 解密 → 改名」这条交付链。逐字节对比的基准就是**旧下载函数自己的产出**（`download` 对另一个只回 `200` 整份的假服务器、同一份密文做一次性下载），所以比的是真函数而不是复制品；#10 之后旧函数也走同一套实现，但它的产出在同一条用例里先与 `decrypt_audio_with_key` 的批量解密结果逐字节对齐，独立基准仍然成立。失败侧两条：解密失败保留 `.part`/记录且不碰旧目标（再调一次时 416 只重做解密，仍失败也保留密文）；改名被目录挡住时不留半截目标、不删加密数据。另有一条钉「只重跑解密」的恢复路线（第一次交付被目录挡住 → 第二次 `416` 判已完成、`transferred == 0` 只解密），顺带钉住上次留下的 `.dec.tmp` 被截断重用。#10 又补了六条钉旧包装：只发一次请求且不带 `Range`、忽略可续传留下的暂存、下载段失败后暂存全删、交付段失败后暂存全删、明文流照样交付、失败时保留预存的旧目标；#20 再补两条：取流失败（404 / 503 / 连接断开 / 被拒）时保留已有的续传暂存、记录临时名被目录占位时仍整曲落盘。合成素材在 `tests/common/mod.rs`，与 `crypto_tests.rs` 共用 |

## 与上游的实现差异

* **整曲下载改为流式，并收成一条暂存实现**：上游 `Download` 把响应体整块读入
  （`utils.Get`）后再解密，峰值内存 = 明文 + 密文两份整曲；Rust 侧的两条下载入口都按 64KB
  块流式处理（#10 之前 `download_with_info` 是 `http::get_reader` + `crypto::decrypt_stream`
  边下边解；#10 之后旧函数也走「加密暂存 → 解密交付」，峰值只与块大小有关，代价是多一遍
  本地读写，见下文「旧下载函数的转调与策略枚举」）。输出文件与整块路径逐字节一致
  （`tests/crypto_tests.rs` 有回归）。
  音频流专用 Agent 使用建连 10s + 单次读取空闲 20s，不设整首下载总时限，
  避免慢 CDN 上的大体积无损文件被 30s 整体超时截断
  （见 [`sodahub-org/sodam#12`](https://github.com/sodahub-org/sodam/issues/12)）。

* **多轨 MP4 解密（`crypto::{decrypt_audio_with_key, decrypt_stream}`，票 #42）**：上游只按第一条
  `trak` 的 `stsz` 顺序解 `mdat`，遇到带 `text` 轨的曲目会把文字轨的 28 字节当成多余数据，
  报 `decrypted size mismatch`。Rust 侧改为按每条 `trak` 的 `stsc` + `stco`/`co64` 算出每个样本
  的真实偏移，逐样本解密；没有 `senc` 的轨（文字轨）原样透传。所有轨的样本合起来必须刚好
  铺满 `mdat`，中间留空就报错，避免把没认出来的密文原样写出去。表只缺一半、表对不上、
  声明条目数大于实际可读条目数、样本已铺满但后面还有 chunk、`senc` 条目少于样本数、
  或所有轨合计的样本数/字节数超过上限，也都按损坏报错。没有 `stsc`/`stco`/`co64` 的旧
  合成文件退回「按 `trak` 顺序首尾相接」的老口径，同样要求刚好铺满。两条路径（整块 / 流式）
  共用同一份计划，成功输出逐字节一致；失败文案不保证相同（截断时整块报
  `decrypted size mismatch`、流式在读样本时才暴露、报 `read mdat failed`；缺表多 mdat 时
  整块报 `incomplete sample table`、流式看到越过第一个 mdat 的样本先报
  `decrypted size mismatch`，均有用例钉住）。
  票 #45 起支持多个顶层 `mdat`：样本按绝对文件偏移定位，
  所有 `mdat` 的载荷都要被样本刚好铺满，哪一段留空都报错；流式路径按 box 顺序逐个处理
  `mdat`，之间的其它 box（`free`/`udta` 等）原样透传，整块路径也认 64 位加长头的 `mdat`。
  老口径只对单个 `mdat` 有效，多 `mdat` 又缺表时推不出布局，按损坏报错。moof/traf 的真碎片化
  （偏移靠 `tfhd`/`trun` 推算，没有 `stco`/`stsc`）仍不在范围。已知边界：`moov` 的定位仍走
  只认 32 位头的 `find_box`，64 位头 box 排在 `moov` 之前（含 64 位头 `mdat` 且 `moov` 后置）
  的文件两条路径都按 `moov box not found` 拒绝（与单 `mdat` 时一致，有用例钉住）；
  `size==0`（延伸到文件尾）的尾部 `mdat` 不被识别，没有样本指向它时原样透传（与旧版对尾部
  box 的处理一致，有用例钉住），有样本指向它时按损坏拒绝；整块路径顺带认了 64 位头的非
  `mdat` box，旧版会报 `mdat box not found`，属放宽不是回归。流式路径按 box 顺序逐段处理
  `mdat`，每段解密前先核对样本刚好铺满该段载荷；样本位置和 `senc` 记录都不预先展开
  （票 #49，见下一条），计划阶段的内存只跟 `moov` 里的表大小和轨数有关。总样本数仍受
  `MAX_PLAN_SAMPLES`（1M）兜底（票 #44）：声明超过 1M 条样本的畸形文件直接报
  `sample table is unreasonably large`。

* **解密计划改成惰性展开（`crypto::{plan_decryption, plan_track_samples}`，票 #49）**：
  旧实现把每条轨的 `sizes`（4 字节/样本）、`(偏移, 尺寸)` 位置表（16 字节/样本）和
  `PlannedSample`（32 字节/样本）全量落内存，再排序、再核对覆盖——一个几百字节、
  声明 1M 样本的畸形文件能把计划阶段撑到几十 MB。现在计划只记表本身：
   - 尺寸表 `SampleSizes` 只保存定长值或 `stsz` 载荷，按索引现读；
   - 样本位置由 `TrackSamples` 按 `stsc`/`stco`/`co64` 现算，跨轨按（偏移, 尺寸, 轨序号）
     归并（`SampleWalk`）：同偏移时 0 字节样本先出，不会因为先写同起点的非零样本，
     把别的轨的 0 字节样本挤到游标后面；
   - `senc` 只数条目数（`count_senc_records`，不按记录分配），解密时按样本顺序现读；
     变长 `stsz` 表和 `senc` 载荷各复制一份：`senc` 只复制真正读到的那几条记录，
     声明的 box 大小越过父容器时不会整段复制；
     定长 `stsz` 只存两个数值，不复制。
  峰值内存只跟 `moov` 里的表大小和轨数有关，不跟声明的样本数走；两条路径仍然共用同一份
  计划、输出逐字节一致。`MAX_PLAN_SAMPLES`（1M，票 #44）保留，作用变成限制游标走一遍的
  工作量和 chunk 表条目数，不再是按样本展开的内存上限（1M 约够 6 小时音频，正常曲目只有
  几千到几万条，不受影响；公开的独立解析函数 `parse_stsz`/`parse_senc` 仍用 4M，公开口径
  不变）。跨轨归并用小顶堆，每条轨只放一个当前样本，取下一个是 O(log 轨数)，
  不会按「样本数 × 轨数」扫。计划建好后会先空跑一遍游标，表不自洽（chunk 号越界、
  `samples_per_chunk` 为 0、样本数对不上、chunk 表多出来、偏移溢出）照旧报
  `invalid sample table`；`stsz` 条目数超限报 `sample table is unreasonably large`。
  表校验统一在计划建好后做：同一个文件同时有多处损坏时，报错种类可能与旧版不同
  （旧版逐轨边解析边报），单处损坏的文案不变。同一条轨的 chunk 在文件里可以乱序
  （样本跨 mdat 分布时就会出现）：chunk 表按偏移排好序再走，采样顺序与旧实现
  「全量收集后排序」一致；同偏移时零长度的 chunk 排前面。subsample 的 `senc` 记录变长，
  chunk 表里记下每个 chunk 的第一条记录偏移，乱序取记录也是 O(1)，不会反复重扫前缀。
  全量展开的 `table_sample_locations` 只留在测试里当对照。

* **断点续传的判据（`soda::resume`，上游无对应）**：判断函数与 `Content-Range` 解析都只做
  纯计算，不碰网络与磁盘；`pub(crate)` 不对外，因为公开它等于对判断规则做出承诺
  （铁律 2 的例外，见 `AGENTS.md`）。
  - `416` 判据：服务端 `bytes */N` 的 `N` 需**同时**等于本地长度与记录总长才算已完成 ——
    这是 [`#2`](https://github.com/sodahub-org/libresoda/issues/2) 2026-10-28 定的 A 口径，
    已写进 #2 判据表与 #5 验收第 3 条。只比本地长度会把「文件被重新编码成恰好等于本地
    长度、密钥指纹没变」判成已完成，交出旧文件前缀。
  - `416` 只认 `*/N` 形态：带闭区间的 416 头按「没带我们要读的那个头」处理（作废重下）。
    依据是 #2 的「读 `Content-Range: bytes */N`」+「没带这个头时删除旧数据」，2026-10-28 已写进
    #2 判据表明文。
  - **可见性（2026-10-28 定）**：`resume` 保持 `pub(crate)`。铁律 2 例外的出口是「出现外部
    调用方」而不是「口径定稿」——A 定稿只说明规则不再变，不代表该对外承诺；`resume` 是下载
    路径的内部件，将来若真有消费方要公开，公开前在这里记原因。

* **断点续传的取数层（`soda::fetch` 加 `http::get_raw`，上游无对应）**：续传要按这次响应的状态码
  分支，而 `416` 的判断依据就在它的响应头里，所以这一层必须能在 4xx/5xx 时拿到状态码与响应头，
  不能折成一句错误文本。上游 `utils/request.go` 是「非 2xx 即错」的写法，给不了这个；ureq 2.x
  也没有把状态码当正常响应的开关，于是 `http::get_raw` 自己匹配 `Error::Status`，把随它带回来的
  `Response` 当正常响应用（状态码、响应头、流式 body 一个不丢），`fetch::fetch_range` 在它之上
  拼 `Range: bytes={offset}-` 并交回三个事实。
  - **只取数不判断**：范围头交回的就是 `resume::ContentRange`，「能不能接上」仍然只在 `resume`
    那一处；`If-Range` 不由这层拼，走 `options` 透传（#2 定它只作「省一次白下载」的优化）。
  - **可见性（沿用上面 #5 的口径）**：`soda::fetch` 与 `http::get_raw` 都保持 `pub(crate)`。
    这不是把铁律 2 的例外再扩一格：取数层交回的类型就是那个不外见的 `ContentRange`，公开它等于
    绕过 #5 把范围头规则端出去，而且它也没有外部调用方（消费方是 #8 的下载主路径）。出口同一条：
    出现外部调用方时再评估，并在这里记原因。实现票
    [`#6`](https://github.com/sodahub-org/libresoda/issues/6)，上级
    [`#2`](https://github.com/sodahub-org/libresoda/issues/2)。
  - **交给 #8 的三条边界**（都写在取数层的注释里：前两条在 `RangeResponse` 的字段上，
    重定向那条在 `fetch_range` 的函数注释上；这里汇总以免重新发现）：
    状态码是 4xx/5xx 时 `reader` 读出的是**错误页**而不是音频片段；范围请求不带
    `Accept-Encoding`（ureq 见请求里有 `Range` 就不加），服务器仍硬回 `Content-Encoding`
    时字节已被它解压过、与 `Content-Range` 不符，而 ureq 会把 `Content-Encoding` 与
    `Content-Length` 一并抹掉，这层检测不到 —— 兜底是 `Append` 那档比「实际写入字节数 vs
    `末-首+1`」（`200` 那档没有范围事实可比，但它本来就走整份重写，接不上错前缀）；
    ureq 每一跳重定向都剥掉 `Cookie`，`get_raw` 又不像 `get_full` 那样回 `final_url`，
    所以这层看不出「被重定向去了别处」—— 剥 `Cookie` 是 ureq 的既有行为（`get_reader` /
    `get_raw` 走的是同一套），但今天两个下载入口发流都只带 UA 不带 Cookie，
    「带 Cookie 穿重定向」这条路是续传链才走到的。这条同时也是**这层交不回的事实**
    （没有 `final_url`，其余响应头也不外传）：#8 真要在意重定向，就该给 `RangeResponse`
    加字段并在这里记下原因，而不是在 #8 里猜。
  - 上面三条是**读 ureq 2.12.1 源码**得出的。2026-10-30 在 WSL（Linux，rustc 1.99.1）上用
    `src/soda/fetch.rs::range_probe::resume_range_evidence_online`（`#[ignore]`、只读取证、输出
    脱敏）对一次真实取流做了测量（单曲、单个边缘节点）：
    - 偏移从 0 起的范围请求：`206`，`Content-Range` 带 first/last/total；**这次响应没有 `ETag`**
      —— 记录里因此不会有强校验器，`If-Range` 不会发出。
    - 偏移等于总长：`416`，`Content-Range` 是 **`bytes */N`**（first/last 都为空）且 `N` 等于
      元数据里的总长 —— #2 的 A 口径在这条链路上成立。
    - 故意过期（不匹配）的 `If-Range`：服务端回 **`200` 整份**，说明这个边缘**校验** `If-Range`；
      #2 里「多数边缘节点根本不校验它」的前提在这**一次**测量里不成立。样本只有一个边缘、一首
      曲目，不能推广成全局事实；代码仍只把它当「省一次白下载」的优化（#8 的口径不变）。
    这组结论只覆盖这次链路；其它边缘的 `416` 形态、有 `ETag` 的流上 `If-Range` 的实际收益，
    仍要按 `scripts/run-network-tests.sh` 那套护栏多测几次才能写进「已验证」。
  - **一处待授权的规则文**：`AGENTS.md` 移植规范 #6 的入口白名单仍写
    `http::{get, get_full, post_json}`，既漏了既有的 `get_reader`，也没含本层新加的 `get_raw`。
    改那行规则正文要单独取授权，先在这里记着，别把它当成「`get_raw` 是绕过 http 封装的私拉 HTTP」。
    同一份规则文件还欠着另一处：「目录与对照关系」那张表没有 `fetch.rs` / `part_record.rs` /
    `staged.rs` 三行（#6、#7 都没动规则文件，#8 沿用这个先例，只把三张模块登记在本文档的
    函数级对照里）—— 要补同样得单独取授权。

* **断点续传的记录文件（`soda::part_record`，上游无对应）**：实现票
  [`#7`](https://github.com/sodahub-org/libresoda/issues/7)，口径来自
  [`#2`](https://github.com/sodahub-org/libresoda/issues/2)「记录文件与「还能不能接上」的判据」一节。
  五个落盘名字都由目标路径推导（规则也写在 `part_record` 的模块头 —— #2 的用户故事 20 要求
  「命名规则固定并写进文档」）：`{目标}.part` 装未下完的**加密**字节、`{目标}.part.meta` 是记录、
  `{目标}.part.meta.tmp` 只是原子写的临时名（改名成功后不残留，读记录那条路永远不认它）、
  `{目标}.part.lock` 是并发锁的名字（取锁属于 #8）、`{目标}.dec.tmp` 是 #9 解密输出的临时名
  （写法与改名属于 #9 的交付阶段，名字仍在这一处推导）。
  7 天清扫要扫的目录同样由目标路径推导（`purge_expired_parts(target)` 取推导出的 `.part` 的
  `parent()`，不在 `target` 上另算一次），调用方只拿着最终路径这一个概念。

  - 记录只有票面那四样：总长、强 `ETag`、密钥指纹、写入时的字节数。JSON + `deny_unknown_fields`，
    认不出的字段（多一个、少一个都算）不当「半可信的记录」用。
  - 判龄用文件 mtime，**不记时间戳**：票面把记录限定成四样，加第五个字段要先改票。两种判不出
    年龄的情况都不删：拿不到 mtime（文件系统不支持）→ 整对不动；mtime 在未来（有人把时钟往回
    拨过）→ 按 0 龄算，这份暂存要等时钟追回去才会被扫掉。删除不可逆，宁可留到下次。
  - 指纹是**密钥字节**的 MD5，复用 `qr_login::md5_hex_upper`（只为「两次是不是同一把」的等值判断，
    不承诺安全强度，也不为此新增依赖）。输入取 `crypto::hex_decode(crypto::extract_key(..))` 的
    字节，不是 `play_auth` 串、也不是它的十六进制文本：#3 记下过同一个密钥可能有大小写两种写法。
  - `ETag` 只滤掉 `W/` 这个弱标记（弱校验器用不了 `If-Range`，记了没有下游用途），比较忽略大小写
    （票面第 2 条的依据是厂商会改写大小写）。除此之外不校验引号与字符集，也不参与
    「能不能接上」的判断（同 `ResumeProbe` 的口径）。
  - 「记录与数据只有一方在、或记录写的字节数与磁盘真实长度不符 → 两边一起删」发生在调用
    `decide_resume_action` **之前**：这条边界写在 `ResumeProbe` 的文档里，#7 票面没写。
    一起作废删的是**普通文件与符号链接**（`remove_file` unlink 的是链接本身，不碰它指向的文件）：
    把链接留在自己的暂存名上，#8 下一次用跟随语义的 `File::create` 建 `.part` 就会写穿到别处。
    目录与管道这类「名字撞上但不是文件」的位置仍不动 —— 那不是本 crate 的暂存，删它才是越界
    （`write_record` 只碰记录那一侧，数据位置上的障碍由 #8 写第一个字节时拿到自己的 I/O 错误）。
    真要删的那个文件**删不动时如实报错**：Windows 上杀软或索引器的
    共享冲突会让 `remove_file` 失败，Linux 的 `unlink` 却几乎总能成功 —— 这里不能假装「已作废」，
    否则调用方会往一份还在盘上的旧字节后面追加。`.part` 是 0 字节时也一并作废：没有可接的字节，
    而「总长 0 + `416 bytes */0`」会被判成「已下完」，交出去的是个空文件 —— 正是用户故事 8 排除
    的那种。记录位置被目录占着时也不能先 `File::open`：同一个调用在 Linux 上成功、在 Windows 上是
    ACCESS_DENIED，类型判断必须排在打开前面，否则两个平台的分支不一样。`record.total_len` 交给
    调用方时只保证「不小于本地长度」，**不保证是真的**：#8 不能拿它预分配（内存安全铁律 1）。
  - 类型判断一律用 `symlink_metadata`（lstat）而不是 `metadata`：跟着链接去 stat 会把
    `X.part -> /nowhere` 这种悬空链接读成「什么都没有」，于是扫目录删掉它配对的记录、链接却留在
    原地。判不成 `File` 的位置在扫目录时一律「不动」。临时名的写入用 `create_new`（O_EXCL）而不是 `File::create`：既不静默截断另一个写者
    正在用的同名临时文件，也不写穿被人放在那个位置上的链接。判类型与打开之间还剩一个理论上的替换
    窗口 —— 能把暂存目录变成攻击面的人本来就能直接改暂存内容，那条路归 #2 已有的「锁不可靠时
    退回重下、不产出坏文件」（该保证以锁可用为范围，同 #8 一节的说明）。
  - 7 天清扫只动**认得出是我们的**的暂存对：记录必须按那四样读得出来，光名字撞上不算 ——
    一对同样叫 `X.part` / `X.part.meta` 的别人家文件不该由我们按名字删（`.part` 这个后缀不是
    本 crate 独占的 —— Transmission 之类的未完成文件就叫 `X.part`）。临时名是唯一靠名字认的：
    它的定义就是「可能只写了一半」，内容判不了。反过来 `load_record` 敢删没配对的 `.part`，
    是因为它只动**调用方正要写的那个目标**。换来的漏是「记录还没写下就崩溃」留下的孤立 `.part`：
    扫目录不碰没配对的 `.part`，它要等同一目标再次下载时由 `load_record` 清掉。名字撞上但记录
    读不出来的那一对走同一条路 —— 扫目录认不出它，但 `load_record` 的口径是「凑不成可信的一对就
    一起作废」，所以它不会永久留着。`*.dec.tmp`（#9 的解密输出临时名）**不单独按后缀认**：它跟着
    同一目标那一对过期记录一起被收（名字由目标名推导），没有配对的孤立残骸留给下一次同目标交付
    截断重用 —— 否则「光名字撞上就删别人文件」的口子就开了（`.dec.tmp` 不像 `.part.meta.tmp`
    那样带 `.part.` 命名空间）。四样字段将来若改了名，旧记录一律读不出来，扫目录这条路就再也
    碰不到那些过期的一对：**改格式时必须同时留一条清旧格式的路**，或先清一遍缓存。两边都过期时
    **先删数据再删记录** —— 反过来一旦只有第一步成功，就正好造出前面说的那种孤儿。
  - 清扫是**尽力而为**：先按名字认出记录族再 stat（下载目录里成千上万个无关文件不该被逐个问一遍），
    单个条目 stat 失败或删不掉（OneDrive 占位符、杀软占用）就跳过它留给下一轮，连目录都打不开
    （没建、是文件、ACL）也照样返回成功 —— 一次顺带回收不该挡住下载，所以 #8 可以放心地 `?` 串它。
    唯一的错误来源是目标推不出暂存名（`/` 这种报 `invalid_input`），那是调用方的用法错误。
    目录取自推导出来的 `.part` 的 `parent()`，裸文件名退到当前目录；「7 天」这条判据只写在
    `expired` 一处，扫目录两侧都读它。
  - **锁**：#2 规定 `.part` 的所有读写都在 `{目标}.part.lock` 下、不能有绕过分支。那把锁由 #8 取，
    `write_record` / `load_record` / `discard_parts` 都假定调用方已持有；同目标的并发只能靠那把锁
    （`create_new` 挡不住两个真写者，取舍写在 `open_record_tmp` 的文档里）。
    **`purge_expired_parts` 是唯一的例外**：它动的是别的目标的暂存，当前目标的锁管不到，所以它靠
    「只删两边都超过 7 天没被写过、且记录认得出是我们格式的一对」自证安全 —— 真在下的文件不会
    7 天没被写过。
  - 票面第 6 条「**在下次下载时**被清掉」的那个调用点**已经在 #8 的下载主路径上**（`staged.rs`
    的顺序：取锁 → `purge_expired_parts` → `load_record` → 判断 → 写盘），并由两条端到端用例钉住：
    别的目标留下的过期一对会在这次下载开始时被回收，**本次目标自己**那对过期暂存要在读记录**之前**
    被清掉（判据是线上真发出的 `Range: bytes=0-` 而不是 `bytes=200-`，见 `staged_tests.rs` 的
    `expired_staging_of_this_target_is_purged_before_the_record_is_read`）。到 #8 落地的这次合入，
    #7 的第 6 条才算按行为验收，而不只是「机制到位」。
    `etag_matches` 则相反：#8 **没有**调它 —— #2 把 ETag 排除在「能不能接上」的判据之外，而发
    `If-Range` 要的是 `record.etag` 原值，不是比较结果。票面第 2 条要的是「比较忽略大小写」这件事
    有实现、有用例，所以函数与用例都留着，代价是它没有消费方，靠一处 `#[allow(dead_code)]` 挂住
    （挂在哪一处的理由写在那个函数上面）。
  - 给 #8 的四条义务，以及 #8 落地后的去处：锁名从 `StagedPaths::lock` 拿、锁自己取（`staged.rs` 的
    `acquire_lock`）；清扫排在 `load_record` **之前**（顺序有端到端用例钉住，见上面那条）；
    `purge_expired_parts` 除 `invalid_input` 外不会失败，可以直接 `?`（#8 就是 `?` 串在写盘之前的）；
    **别拿 `record.total_len` 预分配**（AGENTS.md 内存安全铁律 1）—— #8 全程按固定的 64KB 块读写，
    没有任何按响应或记录里的长度开出来的容器。
  - 已知限制：本模块**判类型**用 lstat（不跟随链接），但**改名**与**打开**仍按平台语义处理链接位置：
    `rename` 会把链接本身替换掉、`remove_file` 删的是链接而不是它的目标。缓存目录本身不可信时，
    续传可能作废重下而不是接上 —— 与 #2 已写明的「网络文件系统上的锁不可靠」同类：后果限于这份
    暂存自己，不会产出坏的目标文件。
  - **可见性**：整模块 `pub(crate)`。理由不是照抄 `resume`：`part_record` 公开出去承诺的不只是一段
    判断，而是**一个落盘格式** —— 四样字段名一旦公开就冻结，而 #7→#9 期间这套判据还在被审查改
    （这条 PR 里就改了记录可信度的判据与作废的范围）。#2 说的「以后加字段不破坏调用方」是给结果
    结构（`#[non_exhaustive]`）讲的，没给落盘格式这种保证。出口同 `resume`：出现外部调用方时再评估。
    #8 落地时删掉了 `resume.rs` 里 `ResumeAction` / `ResumeProbe` / `decide_resume_action` 三处的
    逐项 `#[allow(dead_code)]`，以及 `fetch.rs`、`part_record.rs` 顶部的模块级放行 —— 这三样现在
    有 `staged.rs` 这个非测试的消费方。#9 又删掉了 `staged.rs` 顶部那条模块级放行（对外入口
    `download::download_resumable` 成了它的非测试消费方）。**只剩一处**：`part_record::etag_matches`
    上的逐项放行（它的出口是「出现消费方，或改成拿 `If-Range` 校验响应」，跟 #9 没关系）。判据是「被死码用到仍算被用到」：#6 落地时把 `parse_content_range`
    的放行删掉过，而它只被当时还没人调的 `fetch_range` 用到，clippy 不报 —— 所以 #8 用掉的那些
    放行现在确实可以删；`staged.rs` 自己那一格由 #9 删掉后，**续传链的四个模块里**只剩 `etag_matches` 那一处（仓库别处还有 `cdp_signer` 的放行，不属续传链）。

* **断点续传的暂存下载主路径（`soda::staged`，上游无对应）**：实现票
  [`#8`](https://github.com/sodahub-org/libresoda/issues/8)、
  [`#9`](https://github.com/sodahub-org/libresoda/issues/9)、
  [`#10`](https://github.com/sodahub-org/libresoda/issues/10)，口径全部来自
  [`#2`](https://github.com/sodahub-org/libresoda/issues/2)（文件怎么落、请求次数与重试边界、
  「没下完的文件留不留」那张表、并发四句）。这一层先把**加密**字节落到 `{目标}.part` 并写好
  `{目标}.part.meta`，再在同一把锁下解密、改名到位（#9）；对外的详细结果结构见下一节，旧下载
  函数已在 #10 转调（两种策略见下文「旧下载函数的转调与策略枚举」）。
  - **可见性**：`download_staged_to_file` 与 `StagedDownload` 都是 `pub(crate)`，模块也不 `pub`；
    对外入口是 `download` 的三个公开函数（#9 的 `download_resumable` 与 #10 转调的
    `download` / `download_with_info`），这里交回的五个事实是 `DownloadReport` 的内部件
    （旧策略的包装层丢弃它，不对外新增报告）。
    铁律 2 的例外按同一口径走（出口是出现外部调用方）：`staged` 现在有唯一的非测试调用方，
    模块顶部那条 `#![allow(dead_code)]` 已随 #9 删掉；只剩 `part_record::etag_matches` 那一格
    （它的出口与 #9 无关，理由写在那个函数上面）。
  - **锁的实现选了 std，代价是 MSRV**：`{目标}.part.lock` 用
    [`std::fs::File::try_lock`](https://doc.rust-lang.org/std/fs/struct.File.html#method.try_lock)
    （Unix 是 `flock` 的 `LOCK_EX|LOCK_NB`，Windows 是 `LockFileEx` 的
    `LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY`），正好是 #2 要的那三件事：不等待、独占、
    句柄关闭即由内核释放。它 1.89 才稳定，而本 crate 原先声明 `rust-version = "1.75"` —— 于是
    `Cargo.toml` 提到 **1.89**（2026-10-29 与维护者当面谈定）。选它而不是 `libc::flock` +
    `windows-sys::LockFileEx` 手写两条分支，是因为后者要多两个直接依赖、一段 `unsafe`，还要长期
    养着「这半条路径只在某个平台被编译」的分叉；用 std 就没有这条分叉，两个平台跑的是同一份代码。
    代价如实记着：MSRV 从 1.75 提到 1.89 是对外的承诺变化，`1.75 ~ 1.88` 之间的调用方会编不过
    （Cargo 会在解析阶段就报错，不会让他们跑到一半才发现）。往这个版本线上再加别的 1.8x API 之前，
    先在这一格把新理由补上。
  - **打开锁文件的方式**：`read + write + create`，不是 `append`。std 的文档写明 Windows 上只以
    append 打开的文件锁不住，而 `try_lock` 要求句柄有写权限；锁文件建出来就**不删**，也不检测陈旧锁
    （#2 定了「进程结束时由内核释放」），代价是每个下过的目标在目录里留一个空的 `{目标}.part.lock`。
    这个后缀不在 #7 那套清扫认的名字族里，所以它不会被顺带回收 —— 它不影响正确性，但属于
    「清理缓存的人要知道有哪些名字」那一档（#2 用户故事 20），命名规则已经写在 `part_record` 的模块头表格里。
    还有一条与 #7 那节末尾同类的限制，如实记着：`create(true)` 是**跟随**语义的 —— 有人在
    `{目标}.part.lock` 这个名字上放一个指向别处的链接，这次就会去锁那个被指向的文件，于是同一目标的
    两路下载可能各自以为拿到了锁。#7 已经写过同一个窗口（判型用 lstat，打开与改名仍按平台语义），
    而能把自己暂存目录变成攻击面的人本来就能直接改暂存内容；这一层不再加第二道判型，换不来什么。
    后果限于这一次暂存：交出去的是两路 interleaved 的字节。#9 的解密**不保证**能认出来 ——
    样本边界可能仍然自洽，解出来会是噪声；「不会产出坏文件」这条因此在锁可用的范围内成立。
    同进程内由调用方按路径互斥兜住（#2 的「库内不再加进程内的锁表」），跨进程只在锁可靠时成立。
    同一条口径也覆盖 `.part` 名字上是链接的情形（#7 的
    「一起作废」会先把那个链接 unlink 掉，才轮到这条路径用 `File::create` 建文件）。
  - **「数据文件的所有读写都在锁下，没有绕过的分支」（#8 验收第 5 条）怎么算成立**：本次目标的
    `.part` 与 `.part.meta` 只在 `acquire_lock` 之后才被碰，拿到锁之后的第一件事是 7 天清扫 ——
    撞锁的那一次连清扫都没做（用例两头都钉住：占着锁时那对过期暂存仍在原地，放锁之后才被清掉）。
    清扫这件事有两种范围，别混：它可以在锁内删掉**本次目标**那对满 7 天的暂存 —— 这正是「取锁 →
    清扫 → 读记录」这个顺序要成立的原因，用例断的是线上真发出的是 `bytes=0-` 而不是停在旧偏移上；
    它也可以在锁外删掉**别的目标**那对 —— 说清楚：这句里「锁外」指的是**别人那把 `.part.lock`**，
    清扫本身是在本次目标的锁里跑的（用例断的就是撞锁时它一步都没做）。那对文件是 #7 模块头写明
    的例外（本次目标的锁管不到它们，自证依据是「只删两边都 7 天没被写过、且记录认得出是我们格式
    的一对」），不是这一层新开的绕过分支。#7 那句「真在下的文件不会 7 天没被写过」留一个窗口：
    某一路刚 `load_record` 了一对满 7 天的暂存、还没写下第一个字节时被别人扫掉 —— 后果是那一路
    发现自己没下完、下次整份重来，不会产出坏文件（`#2` 的兜底口径）。
  - **撞锁**：返回 `SodaError::Io("download target is being staged by another download")`，在
    **发出请求之前**就返回（用例断的是假服务器一条请求都没收到）。不改公开的错误类型（#2 的
    「明确不动」）。
  - **新增的错误文案**：状态码那一档只写 `http request failed: status {N}`（沿用 `http.rs` 的既有
    措辞），里面没有流地址也没有 Cookie。这些文案都不参与 `SodaError::is_missing_entitlement` 的
    子串判断 —— 那条靠的是上游那几条老字符串，一个都没动。
  - **第 2 次请求的判据是这张票定的口径**（#2 只说了「退回整份时最多多发一次」，没说哪些响应算退回）：
    只有服务器**答了话**却接不上时才重发 —— `206` 的起点或总长对不上、`416` 的总长对不上（含只认
    `*/N` 那条）、`206` 根本没带范围头、以及**密钥指纹与记录里的对不上**（旧字节的身份没人能证明，
    重取的那把才是这次的）。`4xx`/`5xx` 走 `RestartFromZero` 也**不重发**：那是一次失败，#2 要求第一次就返回，
    留着旧数据等调用方决定要不要再试。`200` 更是直接用手上这一份正文重写，本来就不需要第二次请求。
  - **没有旧数据时不调用判断函数**：`ResumeProbe` 要的是「记录里写了什么」，空手上路没有记录，
    所以那条分支只看这次响应能不能当「从 0 开始的整份」（`200`，或 `206` 且起点真是 0）。
    这样第一次调用也只发一次 `Range: bytes=0-`，不浪费请求，而且顺带拿到了 `Content-Range` 的总长。
  - **总长的来源分两档**（#2 没写这条，是实现时不得不定的）：`206` 用这次 `Content-Range` 的总长写进
    记录；`200` 没有范围事实，只能用「交付的字节数」当总长。后果是**不理范围请求的服务器下不存在
    续传**：一次 `200` 断在半路，记录里的总长就是那个半截长度，下一次服务器照样答 `200`，于是整份
    重下 —— 与 #2「服务器不认范围就安全退回整份」同构，只是省不了。这不产出坏文件：所有「接上」的
    结论都要求总长与服务器这次说的一致。
    还有第三种更弱的一档，如实记着：`200` 连 `Content-Length` 都不给（也不是 chunked）时，EOF 就是
    唯一的「读完」证据 —— 这一层没有任何事实能判它被截短过，只能按读完算，与今天的一次性整份下载
    （`http::get_reader` + `io::copy`）同口径，不是这条路径新开的口子；用例
    `a_length_less_full_response_is_counted_as_complete_at_eof` 钉住这个形状（给了多少就记多少，
    不会凭空多出长度）。**声明了**长度的那种截短走的是另一档：ureq 报 `UnexpectedEof`，归「断流保留」。
  - **记录一次调用只写一次**（写完正文之后），不在传输中途重写。崩溃（进程被杀）留下的「`.part` 比
    记录长」由 `load_record` 一起作废，所以这条路径保证的是**断网接得上**，不保证**被杀也接得上**。
    出错的分支反过来要把记录**对齐**到 `.part` 的真实长度（`keep_record`），对齐不上（stat 读不到、
    记录写不进去）就什么都不做，交给下一次的「一起作废」—— 宁可重下，不能接上一段没人能对上的字节。
  - **交付字节与这次承诺的区间不符 → 一起作废**：多给（#6 记的那条兜底，服务器违规压
    `Content-Encoding` 把字节解压过）与「读得完但比区间短」（服务器自己的两个数对不上）同档。
    而**中途断**（ureq 对没读满的 `Content-Length` 报 `UnexpectedEof`）与写盘失败（含磁盘满）是
    「留着下次接」那一档 —— 这两种情形在错误上分不清，判据只能是「字节数与这次承诺的对不对得上」。
  - **处置表按状态码落地**：`404`/`410` 删（下架/不存在），其余状态码与所有 I/O 失败保留
    （鉴权失败、`5xx`、认不出的、磁盘满、断流）。表里「数据本身有问题」那一格在这一层是上面那条
    「交付字节与这次承诺的区间不符」；**本地解密失败不在这一层** —— 它归 #9，且 #9 的处置是
    **保留**加密数据（见下一节），与那一格讲的不是同一件事。
    「磁盘满」与「断流」是同一条分支（读流或写盘报回来的 I/O 错误），断流那两条用例同时钉住了
    这一档；单独造一个 `ENOSPC` 要只读目录或磁盘配额，跨平台不可靠，没做。
    #2 用户故事 11 的「无权益」不在这一层判：它由 `resolve_download_info` 兑现成**试听回退**
    （`Ok` + `is_preview`），不是错误；下载与交付照常走完，暂存对在交付成功后作废，所以没有
    「无权益就删」的格子。取流以错误形式失败时（`player info url not found`、`returned preview
    stream` 等）按 #2 表里「认不出的失败」保留 —— 不凭字符串猜一个会删数据的判据。
  - **「删不动」在两档里的待遇不一样，是有意的**：接下来就要建 `.part` 的那条路（退回整份）让
    删除的失败传出去 —— 旧数据还在原地就会写出「接在没人认领的字节后面」的文件；已经决定失败
    退出那条（状态码层面的失败）吞掉它 —— 调用方拿到的本来就是失败，不会误以为旧数据已经没了，
    那对文件留给下一次同目标的下载重新走一遍这张表。#7 那条「宁可这次失败，也不能让调用方以为
    旧数据已经没了」管的是前者。
  - **不做的事**：库内不重试、不等待、不睡眠、不加进程内锁表、不做磁盘压力淘汰（#2 的「明确不动」）。
    `fsync` 也不做（同上，几十 MB 的同步代价换「重下即可」的失败模式）。
    这条只覆盖下载与续传层；签名器的 HTTP 调用是另一条路径（票
    [`#57`](https://github.com/sodahub-org/libresoda/issues/57)，见「签名器 HTTP 调用有界重试」
    一节）：它幂等，调用方也拿不到结构化错误，退避只能放在库内。
  - 已知限制照 #2 那条：网络文件系统上的锁不可靠，此时续传可能失效并退回重下，但不会产出坏文件
    （这句话在**锁可用的范围内**成立；锁完全失效且两路交错写时这一层不保证能识别，见上文
    「锁的实现选了 std」那一节）。

* **断点续传的解密与详细结果（`download::download_resumable`，上游无对应）**：实现票
  [`#9`](https://github.com/sodahub-org/libresoda/issues/9)，口径来自
  [`#2`](https://github.com/sodahub-org/libresoda/issues/2) 的「公开接口」一节与用户故事 12/17/18。
  - **可续传的公开入口只有一处**：`download::download_resumable(&Soda, &Song, &Path)`（同名方法
    `Soda::download_resumable`），一次调用完成「解析流 → 暂存加密字节 → 解密 → 改名到位」。输入
    沿用旧下载函数的 `Song`；流地址与密钥都由 `get_download_info` 解出来，调用方不传暂存路径
    （#2：路径由库推导）。#10 之后 `download` / `download_with_info` 也走同一套实现，但走旧策略、
    不交报告（见下文「旧下载函数的转调与策略枚举」）。`staged` / `part_record` / `resume` /
    `fetch` 仍不公开。
  - **结果是 `DownloadReport`**，五个传输事实 `pub` 字段：`resumed_from: Option<u64>`（没接上为
    `None`）、`transferred`（本次从网络写入的字节）、`on_disk`（交付前 `.part` 的字节数）、
    `total_len`、`status`（把字节交给调用方的那一次请求的状态码）。**成功交付时 `on_disk` 必然等于
    `total_len`**（本层只在下完时返回 `Ok`）；两个字段仍然独立，是为了让调用方别用
    `total_len - transferred` 反推磁盘字节 —— 续传时那个差是旧字节数，不是这次写下的数。结构标
    `#[non_exhaustive]`，以后加字段不破坏调用方。
  - **`stream_info` 字段（#55）**：`DownloadReport` 还带 `stream_info: DownloadInfo` —— 本次实际
    交付的那条流（音质/码率/格式/`is_preview`/`play_auth`）。它与落盘字节来自**同一次取流**：
    `download_with_strategy` 只解析一次、把同一份 `DownloadInfo` 同时交给暂存路径与报告（#10 的
    「不二次解析」前向约束），续传、协议退回整份、`416` 判已完成三条路径上都成立 —— 追加与 416
    完成要求这次密钥指纹与记录一致（`resume.rs` 的守卫，指纹不符按作废重下处理），退回整份与
    重发则直接用这次解析的 URL 取流。`416` 完成这条的口径分两种：**加密流**是推断 —— 指纹
    一致即同一把密钥（#3：同一个文件可能换发不同的 `play_auth` 而密钥不变），不同档位会
    换密钥、被 `resume.rs` 的守卫拒掉整份重取，据此认为音质 / 格式 / 试听是同一条流；残余风险
    与 `resume.rs` 为字节本身记的同一条（指纹只证明同一把密钥，不证明同一个文件）。
    **明文流没有身份证据** —— 指纹是空密钥的 MD5，所有明文流共用，`416` 复用的字节属于哪条流
    无从验证，报告的就是这次解析的结论。记录（#7）不存流地址，签名 URL 级来源一律不承诺。
    #55 不新增判据、也不改记录格式（#7 把记录限定成四样，加字段要先改那张票）；
    **调用方不要再调 `get_download_info` 补流信息**：那是一次
    重新解析，可能给出另一条流（换 CDN / 换档位 / 新 `play_auth`），拿它写档位/试听记录会把
    A 流的信息写到 B 流的文件上。为此移除了 `DownloadReport` 的 `Eq`（`DownloadInfo` 含 `f64`
    无法 `Eq`；`PartialEq` 保留）—— 这是 #55 对公开项的唯一修改，按铁律 2 在此记录。
  - **解密在锁内，输出先落到同目录的临时名**：`{目标}.dec.tmp`，写完 `flush` 之后 `rename` 到
    目标。与目标同目录是为了不跨设备 —— 跨设备的 `rename` 直接报错（`EXDEV` /
    `ERROR_NOT_SAME_DEVICE`），**不会**退化成拷贝。目标只被最后那次原子改名碰过，解密或改名失败
    都不会留下半截目标；失败路径顺手删掉临时名（删不掉也不改这次失败的性质）。
    这把锁与下载是同一把 `{目标}.part.lock`，守卫的作用域从取锁一直覆盖到交付返回：解密读的就是
    `.part`，#2 要求 `.part` 的所有读写都在锁下。**「交付期间锁仍被持有」没有单独的用例**（没有
    跨平台的稳定观测点），由 `download_staged_to_file` 里单个 `_lock` 的作用域保证；用例钉的是
    锁本身的语义（#8 的撞锁与 `try_lock` 探针）。下载段因此拆成 `open_staged_target`（推导名字、
    建父目录、取锁）+ `download_staged_locked`（假定已持锁），`download_staged_to_file` 把两者与
    `deliver` 串起来；`staged_tests.rs` 用的
    `download_staged`（只下载、不解密）现在是 `#[cfg(test)]`，避免把一条没有生产调用方的入口
    留在库里。
  - **解密失败不删 `.part`，也不删记录**（#2 用户故事 12 / 实施决定）。「只重跑解密」的恢复路线
    没有单独的公开入口：再调一次 `download_resumable`，服务端若回 `416`（总长同时等于本地长度与
    记录总长）就判已完成、**一个字节都不再传**，直接重做解密；服务端不认范围请求时退回整份。
    `tests/download_resumable_tests.rs` 有两条用例钉这条恢复路线：一条用被目录占住的 `.dec.tmp`
    制造交付失败、第二次 416 只解密（`transferred == 0`）；另一条让**真正的解密失败**后再来一次
    416，断言仍然不再传字节、密文继续留着。处置表里「数据本身有问题 → 删除」那一格讲的是
    **交付的字节**与这次 `Content-Range` 不符（下载层已经落地），不是本地解密失败 —— 两处判据别混。
  - **错误变体不按阶段对齐**：下载段（写 `.part`）的 I/O 失败被包成
    `SodaError::Http("staged download interrupted: …")`（#8 的既有文案）；交付段里
    **建临时名 / 打开 / `flush` / 改名**是 `SodaError::Io`，而**解密过程中的读写错误**又被
    `crypto` 包成 `SodaError::Crypto`（`read box header failed` / `write failed`）。同一类磁盘
    故障可能落在三种变体里；`SodaError` 不改公开形状（#2 的「不改公开的错误类型」），调用方别按
    变体判「磁盘满」。
  - **交付成功才作废暂存对**，且删除是尽力而为：删不掉只会留下缓存垃圾，不能让调用方以为这次
    下载失败；下一次同目标下载由 `load_record` 的「凑不成可信的一对就作废」收尾。
  - **明文流**（没有 `play_auth`，SEO 接口对免费歌曲返回的 m4a）没有密钥：暂存的字节就是成品，
    解密这一步退化成照抄，但走的还是「临时名 + 改名」同一条交付路径。记录里的密钥指纹此时是
    **空密钥的 MD5**，与真密钥不同；在明文与加密之间切换会让指纹对不上，续传作废重下
    —— 这是想要的保守行为（`part_record` 的指纹用例钉住两个指纹不等，#5 的判据钉住不等的后果）。
    正因为「空密钥」是明文的哨兵，畸形的非空 `play_auth`（`extract_key` 解出空串）**在发流请求
    之前**就按 `invalid aes key length` 拒掉，不会与明文流的指纹撞车（`download_resumable_tests`
    有一条；`crypto_tests` 另从 `decrypt_audio` / `decrypt_stream_with_auth` 两个入口各断一次）。
    长度校验收在 `crypto::key_bytes_from_play_auth` 里，两个移植入口与 #9 共用 —— 对它们而言文案
    与时机（先于任何解析/读取）都不变。
  - **已有目标文件被原子替换**：目标已存在、且没被别的进程占着时，`rename` 覆盖它是正常行为；
    用例在 Linux（CI 唯一的平台）上先摆一个旧目标再下载。Windows 的 `MoveFileEx` 语义相同，但
    本仓库 CI 不跑 Windows，这一档没有 Windows 证据。目标是个目录时两平台都失败（也有用例）；
    目标被别的进程打开时 Windows 上会因共享冲突失败 —— 这一档同样没有用例，失败时旧文件保持
    原样、加密数据保留。
  - **无权益**：见上一节末尾 —— 取流阶段兑现成试听回退（`Ok` + `info.is_preview`），不是失败，
    所以处置表里没有「无权益就删」的格子；以错误形式出现的取流失败按「认不出的失败」保留，不凭
    字符串猜一个会删数据的判据。
  - **已知限制**：`.dec.tmp` 用 `File::create`（有就截断），与 #7/#8 记过的同一类窗口 —— 有人把
    那个名字做成链接时，写入会跟随到别处。能把自己缓存目录变成攻击面的人本来就能直接改暂存内容，
    这一层不再加第二道判型。进程被杀留下的半截 `.dec.tmp` 会在下一次同目标交付时被截断重用；
    该目标再也不下载时，由 7 天清扫跟着同一目标那一对过期记录一起收走（它不单独按后缀认；
    名字也登记在 `part_record` 的表里）。同一目标「一起作废」时也顺手收它，删不掉不算作废失败。
    清扫里 `.dec.tmp` 与整对同一轮处理：先删数据、再删临时名与记录，不存在「只删临时名、`.part`
    还在」的中间态。
  - **真机证据（2026-10-30，WSL Linux）**：`src/soda/fetch.rs` 的 `#[ignore]` 探针实测到
    `416` 带 `bytes */N` 且 `N` 与总长一致、过期 `If-Range` 被服务端校验（回 `200`）；详情与
    单点局限见上文 #6 一节。公网取流没有加进 `tests/network_tests.rs` —— 探针放在库内是因为要用
    `pub(crate)` 的 `fetch_range`，输出已脱敏。

* **旧下载函数的转调与策略枚举（`download` / `download_with_info`）**：实现票
  [`#10`](https://github.com/sodahub-org/libresoda/issues/10)，口径来自
  [`#2`](https://github.com/sodahub-org/libresoda/issues/2) 的「一套实现 + 一个策略枚举」。
  - **只有一套下载实现**：`download_with_strategy`（`download.rs` 内部）解析一次流，然后把
    同一份 `DownloadInfo` 交给 `staged::download_staged_to_file` 取 `Legacy` 或 `Resumable`。
    两个旧函数函数体内没有任何判断：`download` 转调 `download_with_info`，
    `download_with_info` 转调旧策略；`download_resumable` 转调可续传策略。策略枚举
    `staged::DownloadStrategy::{Legacy, Resumable}` 是 `pub(crate)`，不新增公开面。
  - **不二次解析流**（#9 留给 #10 的前向约束）：返回给调用方的 `DownloadInfo` 就是这次真正
    落盘的那条流。包装函数若自己再调一次 `get_download_info`，会多一次 `pc/track_v2`，且第二次
    可能给出不同 CDN / 档位 / 新 `play_auth`，音质与 `is_preview` 会与文件对不上。
  - **旧策略保持改动前的三条下载契约**：不续传 —— 拿到响应之后才作废这个目标已有的暂存，
    随后用 `File::create` 清空重写（一次连不上 / `4xx` / `5xx` 的失败调用一个字节都没下，不会抹掉
    盘上已有的续传暂存，#20）；只发一次整份 GET，**不带 `Range`**（直接用改动前的
    `http::get_reader`，不是把偏移写成 0 的范围请求 —— 开放式区间可能被边缘封顶，那会把旧
    函数的一次正常下载变成失败）；作废之后任何失败都把本次调用写下的 `.part` / `.dec.tmp`
    一起删掉（「失败即删没下完的文件」，也含 `.part.meta`）。旧策略也写 `.part.meta`，但写
    失败不改变这次调用的结果：整份写完、交付前被杀时，记录能让 7 天清扫认出残骸，下一次
    可续传调用也能捡起来（#20）。
  - **代价：成功路径多一遍整文件读写**（#10 验收第 4 条要求写明）。旧策略也走「先写加密
    `.part`，再解密到 `.dec.tmp`，改名」这条共用路径，所以一次成功下载比 #10 之前多一次本地
    读 + 写，并临时占用约一份密文的磁盘空间；峰值内存仍按 64KB 块计算。这是 #2 明写的取舍：
    不让两条完整的下载路径并存。
  - **与 #10 之前不完全相同的边角**（如实记着，都不是字节正确性问题）：失败时不再删除调用方
    预先放在目标路径上的旧文件（改动前会先截断、失败再删）；成功交付改用 `rename` 替换目标，
    所以目标位置上的符号链接会被替换而不是写穿、硬链接会断开、已有文件的权限位会重置（改动前
    是原地 `File::create` 截断写入；目标只在最后改名时被碰，正是新路径原子性的来源）；同目标
    并发调用现在会撞 `{目标}.part.lock` 并立刻报错，而不是两路交错写；每次调用仍会留下一个
    空的 `{目标}.part.lock`；下载开始前会顺带清扫同目录里超过 7 天的暂存（#7 的兜底，旧函数
    没有这一步）；`discard_parts` 在拿到响应后失败（Windows 共享冲突）会让这次调用失败，而改动
    前会直接开始下载；目标目录不可写时旧函数现在会失败（取锁与改名都需要目录写权限，改动前
    只要求目标文件本身可写）；畸形的非空 `play_auth` 现在在**发流请求之前**就被拒（改动前是下完才在
    解密阶段报错）；HTTP 状态码与连接错误仍走 `get_reader`，文本与改动前一致，但正文中途断流
    被包成 `staged download interrupted: …`（加密流改动前会在 `Crypto` 里报 `read … failed`，
    现在变成 `Http`；明文流改动前是 `Http(err)`，现在还多了前缀），交付段是 `Io` / `Crypto`
    （同 #9）。公开错误类型没变（#2「明确不动」）。
  - **删除计划**：调用方全部切到 `download_resumable` 后的下一个版本，删掉旧策略与
    `download` / `download_with_info` 两个包装；届时是本 crate 的破坏性变更，要在 README /
    本文件记录原因。`DownloadStrategy` 只剩一条路径时也一并删除。
  - **落盘名字、锁与网络文件系统的限制**（#2 用户故事 20 与并发一节；#10 验收第 5 条要求
    「仓库文档写明」）：五个名字都由目标路径推导 —— `{目标}.part`（未下完的加密字节）、
    `{目标}.part.meta`（记录）、`{目标}.part.meta.tmp`（记录的原子写临时名）、
    `{目标}.part.lock`（并发锁，空文件、不删）、`{目标}.dec.tmp`（解密临时名）；完整表格在
    `part_record` 模块头与 README「下歌」一节。
    网络文件系统上的锁不可靠：此时两路下载可能各自以为拿到了锁，续传可能失效并退回重下。
    锁可用时，库不会因此交出「长度自洽、内容错」的文件 —— 所有「接上」的结论都要求密钥指纹、
    本地字节与这次响应的范围同时对上，对不上就作废重下。锁完全失效且两路交错写时，这一层
    **不能保证**识别出来（#8 记过同一限制，交织的字节可能解出噪声）。续传判断只看密钥指纹、
    `.part` 本地长度与这次响应的范围，不读也不校验 `.part` 的内容：所以交错写若把这几项都
    留成自洽，下一轮可续传下载发现不了 —— 没写满时会接在这段字节后面续传，整份自洽时则会
    发一次范围请求拿到 `416`、被判成「已下完」，一个字节都不再传，直接把坏字节解密交付成
    成功结果。旧策略不受影响（拿到响应后一律作废，不看内容）。后果限于这个目标在盘上的暂存对，
    不会殃及其它目标。
  - **测试**：`tests/download_resumable_tests.rs` 八条钉旧包装 —— 一次请求且无范围头、忽略可
    续传留下的暂存、下载段失败后暂存全删、交付段失败后暂存全删、明文流照样交付、失败时保留
    预存的旧目标；#20 两条：取流失败（404 / 503 / 连接断开 / 被拒）时已有的续传暂存原样留着、
    记录临时名被目录占位时仍能把整曲落盘。

* **签名器提前退出时的错误归属（`soda::signature::CommandSignature`，上游无对应）**：实现票
  [`#13`](https://github.com/sodahub-org/libresoda/issues/13)。`write_all` 撞上 `ErrorKind::BrokenPipe`
  不再当致命错误返回，而是继续 `wait_with_output`，交回 `signer exited with {退出码}: {stderr}`；
  其它写入错误仍是 `signer stdin write: {err}`。断管只说明签名器没读 stdin 就退出了，退出码与
  stderr 才是能说明"它为什么退出"的事实；Windows + Git Bash 的管道缓冲会让写入抢在退出之前完成，
  所以这条只在 Linux 上暴露过。公开错误类型没变（仍是 `SodaError::Http`，没新增变体），新增的
  文案本身不参与 `is_missing_entitlement` 的子串判断 —— 但 stderr 是原值拼进错误文本的，签名器
  自己打印出 `requires cookie` 这类子串就会改变分类（这是既有的拼接行为，#13 只是让断管那条也
  走到这里）。对外的契约（签名器必须先把 stdin 读干净再退出）写在 `docs/SIGNER-SERVICE.md` §2.2。
  断管之后子进程仍回 `0` + 合法 JSON 的，**不当签名用**：那份回包不是按这次请求算出来的，报
  `signer exited without reading the request`（CodeRabbit 搬运审查的 minor 成立项）。用例把请求体撑到
  2 MiB 来让写入完不成 —— 这个数超过 Linux 新管道的默认容量、超过 `pipe-max-size` 的默认上限，也超过
  std 在 Windows 申请的 `PIPE_BUFFER_CAPACITY`；逐档出处与「这根管道的容量没人动过」那半个前提写在
  `tests/signature_tests.rs` 对应用例的注释里，此处不复述，免得两处漂。
  这条分支因而钉得住；而「写入被
  管道缓冲吃掉、签名器一个字节都没读」那一半库这边检测不到，只能靠签名器守契约。

* **外部子进程的等待上限（`soda::child::run`，上游无对应）**：实现票
  [`#23`](https://github.com/sodahub-org/libresoda/issues/23)，收掉上一条如实记着的两条限制；
  票 [`#25`](https://github.com/sodahub-org/libresoda/issues/25) 再把所有终止路径从「只 kill 直接
  子进程」改成「终止整棵进程树」。
  `CommandSignature` 与 `CommandRequester` 现在共用一个 `pub(crate)` 执行器
  （`src/soda/child.rs`），口径如下：

  - **顺序**：spawn → 写 stdin 的线程（写完即 drop 写端）+ stdout/stderr 各一个排空线程 →
    主线程按 `timeout_ms` 轮询 `try_wait`（间隔见下一条）。限时内退出由 `try_wait`（底层
    `waitpid(WNOHANG)`）取到状态并完成回收；到点则终止整棵子树（见下一条）→ `wait()` 收尸 →
    收已排空的 stderr → 返回超时错误。所有路径都不再有无界 `wait_with_output`。
  - **终止整棵进程树（票 [`#25`](https://github.com/sodahub-org/libresoda/issues/25)）**：`#23`
    的超时路径只 `kill()` 直接子进程；签名器/请求器作为 launcher 自己拉起的 helper（`ssh`、
    `node`、`sh`、桥接器、浏览器）会继续运行，攥着 stdout/stderr 写端，也会继续持有浏览器会话/
    设备上下文。现在 spawn 时就把直接子进程放进一个能整体寻址的容器；**子进程仍在跑、或
    还要收尸时就直接返回错误的路径**（超时、运行中发现写 stdin 的非断管错误、`try_wait`
    取不到状态、拿不到 stdin、attach 失败且子进程仍在跑）都先终止整个容器再 `wait`：
    - **Unix**：`CommandExt::process_group(0)` 让子进程自成进程组（组号 = 子进程 pid；std 在
      exec 前 `setpgid`，`spawn` 返回时已生效），终止时先 `kill(-pgid, SIGKILL)` 打整组，再
      **无条件**补一次 `Child::kill()`（票 [`#32`](https://github.com/sodahub-org/libresoda/issues/32)）。
      组信号返回 0 只说明组里至少有一个进程收到了信号，不等于直接子进程已死 —— 它可以
      `setpgid` 挪去别的组、留一个 helper 在原组，组杀照样「成功」；只看返回值就会跳过直接子进程，
      接着 `wait` 一个还活着的子进程。此刻还没有任何调用点 `wait` 过，pid 不会被复用后指到别的进程上。
      这里用 `libc` 只为这一个系统调用 —— std 没有「给别的进程发信号」的入口。
    - **Windows**：spawn 前 `CreateJobObjectW` 建作业，spawn 后 `AssignProcessToJobObject` 把
      直接子进程放进去；子进程此后创建的进程自动继承作业成员资格。终止用 `TerminateJobObject`，
      再补一次 `Child::kill()` —— 前者对空作业也返回成功，不能拿它判断直接子进程是否已终止
      （作业没挂上时就是空的）。
      作业挂 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，用于宿主进程异常退出时兜底（句柄随进程关闭，
      作业里的残留进程一并终止）；**成功路径先清掉这个标志再关句柄**，与 Unix 一样不杀选择继续
      驻留的后继进程。错误路径不清这个标志（包括子进程已退出后才发现写入错误、直接返回的那条），
      句柄带着它关闭，残留进程随作业终止；清标志失败时也按同一方向收场（多杀，不漏杀）。
      作业建不出来（spawn 之前）按现有 `Spawn` 报错；子进程放不进去（spawn 之后，文案里的步骤名
      会比实际早一格）先看它是不是已经退出（票 [`#32`](https://github.com/sodahub-org/libresoda/issues/32)）：
      对已结束的进程 `AssignProcessToJobObject` 回 `ERROR_ACCESS_DENIED`（错误 5），那是「起来了又
      很快退出」而不是启动失败 —— `try_wait` 见到 `Ok(Some(_))` 就继续走收集、按退出码/stderr 归因；
      否则终止子进程并报 `Spawn`。判据只看 `try_wait`，**不要**改写成
      `raw_os_error() == Some(5)`：错误 5 还有别的因由（作业时限、活动进程上限、安全限制、
      作业正在终止等），按错误码分支会误伤。票面要求不新增公开错误变体，但不降级成「只杀直接子进程」
      却对外声称能兜住整棵树。两个 crate（`libc` / `windows-sys`）
      本来就以传递依赖在 `Cargo.lock` 里（0.2.189 / 0.61.2），升为按 target 的直接依赖没有改动
      任何已锁版本。
    - **残余边界**：① Windows 的 `CreateProcess` 与 `AssignProcessToJobObject` 之间有窗口，
      这段里创建的后继进程不在作业里；② Unix 上直接子进程**只要还是组长**就不能用 `setsid()`
      逃出进程组 —— `process_group(0)` 先让它成为组长，`setsid()` 会以 `EPERM` 失败（对外部
      签名器/请求器是行为变化，见下一条）。能逃的是：直接子进程 `setpgid` 到别的组 —— 票
      [`#32`](https://github.com/sodahub-org/libresoda/issues/32) 的无条件补 `Child::kill()`
      只覆盖「helper 留在原组」这个子形状（组杀照样「成功」，必须再单打直接子进程；WSL2 实测
      直接子进程死、helper 死）。**先移组再 fork** 的反向形状不在本票覆盖内：helper 落进新组，
      原组杀返回 `ESRCH`，补打只杀直接子进程，helper 仍活着并攥着管道 —— 等待仍有界（本票的
      修复目标达成），但「终止整棵树」没达成，收场同残余边界 ③。要补父向枚举
      （`/proc/<pid>/task/<tid>/children`），**目前还没有票覆盖这个形状**（补之前按 ③ 的收场处理）；
      补的时候记住两条：它只在子进程还活着的终止路径（超时、非断管写错、`StdinUnavailable`）有效，
      `run` 返回 `Ok` 后中间进程已退出的双重 fork 抓不到；它是 Unix 专有，Windows 仍靠作业。
      另一条是直接子进程 fork 出的子进程
      `setsid`（它继承原组、但已不是组长，`setsid` 会成功；经典的双重 fork 守护化是同一件事的
      加强版）。两条路还能叠加：先 `setpgid` 挪走、自己不再是组长之后，同一个直接子进程调
      `setsid()` 也会成功。
      Windows 侧本实现没开 `BREAKAWAY_OK`，默认不允许从作业里 breakaway；③ 逃出容器的
      进程仍可能攥着管道，此时读线程走满 1 s 宽限、stderr 只交出已读到的部分（见「线程收集
      有宽限」）；
      ④ 宿主进程被直接杀死时只有 Windows 有内核兜底（`KILL_ON_JOB_CLOSE`）；Unix 上新进程组
      不再收到终端的 Ctrl-C 组信号，子进程会变成孤儿继续运行；⑤ 既非 Unix 也非 Windows 的目标
      拿不到进程组/作业，只有 `#[cfg(not(any(unix, windows)))]` 的降级实现（只终止直接子进程），
      进程树保证只在这两个平台上成立；⑥ 子进程已经退出后，容器不再按组终止，各条路径的收场
      各不相同：`run` 返回 `Ok` 但请求没交全（断管、写线程超宽限、写线程没送结果）的走成功释放，
      两个平台都留下 helper（Windows 清标志失败时例外），上层报退出码/「没读请求」；`run` 返回
      `Ok` 且请求交全、但驻留 helper 攥着 stdout/stderr 的也走成功释放，宽限到点交出已收到的
      部分（票 [`#26`](https://github.com/sodahub-org/libresoda/issues/26)），每条被攥住的流
      仍要等满 1 s 宽限；回包通常能解析，解析失败时上层报 requester 的「返回无法解析」或
      signer 的 `signer response decode: {err}`；子进程已退出后
      才发现写入错误（非断管）的那条直接返回 `Err(Stdin)`、
      不调用 `release`，Unix 上 helper 留下，Windows 上句柄带着 `KILL_ON_JOB_CLOSE` 关闭会把它
      带走，上层报 `stdin write: {err}`；还有一条入口不同、收场同第一种的：attach 失败而
      `try_wait` 发现子进程已退出（票 [`#32`](https://github.com/sodahub-org/libresoda/issues/32)）
      —— 不调 `terminate`，照普通成功路径走 `release`（Windows 一样清掉 `KILL_ON_JOB_CLOSE`；
      stdin 按约定接管道，所以不会走 `StdinUnavailable` 那条），
      spawn 与 attach 之间创建的后继进程留在外面（残余边界 ①）。这些情况都不当作超时；
      这里也不能补 `kill(-pid)` —— `try_wait` 已经收尸，pid 可能已被复用。
  - **`setsid` 不再是可用的 detach 手段（Unix，票 [`#32`](https://github.com/sodahub-org/libresoda/issues/32)）**：
    `process_group(0)` 已让直接子进程成为进程组组长，它自己再调用 `setsid()` 会收到 `EPERM`
    （`Operation not permitted`）—— 相对 `#25` 之前是行为变化。依赖 `setsid()` 把自己脱离终端/
    进程组的 launcher（外部签名器、请求器）会在这一步收到 `EPERM`：把它当致命错误的按退出码/
    stderr 报出来（`signer exited with ...` / `requester exited with ...`）；忽略它继续跑的能工作，
    但不再脱离原进程组。要 detach 就得 fork 出子进程、在
    **子进程**里 `setsid()`（它那时不是组长），并关掉或重定向继承的 stdout/stderr，否则会撞上「线程收集
    有宽限」那条。宿主被 Ctrl-C 中断时直接子进程也不会跟着收到 SIGINT（组信号只发给终端的
    进程组，见残余边界 ④）。面向使用者的说明在 `docs/SIGNER-SERVICE.md` §2.2。
  - **轮询退避（票 [`#28`](https://github.com/sodahub-org/libresoda/issues/28)）**：`try_wait` 的
    间隔从 `POLL_INTERVAL_START`（0.5 ms）起每拍翻倍，到 `POLL_INTERVAL_MAX`（10 ms）封顶，
    仍然每拍 `thread::sleep`，不是忙等。固定 10 ms 把「子进程退出」这件事量化到约半个间隔，而
    `sign()` 在每一次带签名的请求上都走：`#23` 复核实测同一脚本 `sign()` 197 ms vs 裸
    `spawn + write_all + wait_with_output` 192 ms，票面把这 ~5 ms 归给「约轮询粒度的一半」；
    那条差其实是复合的，账记在下面「计时凭证」，这里只当量级参照。票面还记着 Linux 上签名器本身
    只要 2–3 ms —— 占比不小。退避之后，快路径上最坏的检测误差就是「跨过退出那一拍」的间隔本身：
    签名器 2–3 ms 退出时那一拍是 2 ms、平均 1 ms 上下，而固定 10 ms 时同一格是 10 ms。
    - **为什么是退避而不是直接 1–2 ms**：请求器的等待上限默认 240 s，按 1 ms 轮询等于一次等待里
      打 24 万拍；退避只在开头十几毫秒内多几拍，之后仍是每 10 ms 一拍。
    - **超时精度与上限不变**：到点判据仍是 `started.elapsed() >= timeout`，位置也没动（在 `try_wait`
      之后、sleep 之前），所以超时不可能比 #23 更早触发；退避在 15.5 ms 就封顶，任何一次真实超时
      （用例是 200 ms / 2 s，请求器是 240 s）到点时那一拍都仍是 10 ms，于是**「发现到点」这件事**
      不早于 `timeout`，通常落在 `(timeout, timeout + 10 ms]`；sleep 被调度拖长时还会更晚（10 ms
      是请求的轮询间隔上限，不是墙钟保证）。与 #23 同一区间的话按这个上限读（超时路径返回还要
      再加下面「线程收集有宽限」那条最多 1 s；成功路径三个流各自计时、最坏 3 s，见下条。这一段
      与间隔无关，改动前后一样）。**区间相同，相位不同**：具体落在区间里的哪一点，取决于每拍
      sleep 的累积漂移，本来就不是一条能钉死的毫秒数，改动前后都一样。`#23` 那四条带
      `recv_timeout` 看门狗的计时用例（票 #29 之后四个都是「不读也不退出」；其中两条只打 stderr
      标记再驻留）断言的都是上界，因而都不必调阈值。错误文案一条没改。
    - **计时凭证（这张表怎么读，只写在这一条里）**：`examples/child_poll_probe.rs` 跑同一条最小
      签名器两遍（库路径 vs 裸 `spawn + write_all + wait_with_output`），同一趟里 A/B 交替、预热 5 轮，
      打印 min/p50/p90/mean 与两列的 p50 差值；`.github/workflows/ci.yml` 在 Test 之后跑一次，把表
      打进日志（那一步的 `timeout` / `|| echo` 属于 CI 机制，记在它自己的注释里）。
      **这张表是两条完整路径的端到端对照，不分解，也不构成任何上界**：打印的差值是两列各自
      `sort_unstable()` 之后取中位数再相减（`library.p50 - bare.p50`），不是同一趟的成对差；
      被减的那一侧也在干活（`wait_with_output` 把两根管道读干净、判 `status.success()`、再
      `from_slice` 解析并查一次空签名），而库那一侧反倒把写入与排空跟子进程执行**重叠**掉了 ——
      加项与减项混在一起，差的符号都不受轮询那一格支配。所以这个数**不能**用来论证
      「轮询延迟 ≤ 表里的差」，也不能把「读到 ≤ ~2 ms」当成验收判据（这一点由 PR
      [`#30`](https://github.com/sodahub-org/libresoda/pull/30) 的审查指出，已收回）。
      它仍答得出票面那个「走执行器比裸 spawn 贵多少」—— 用的正是 #23 那对 197 / 192 的同形量，
      只是得按端到端对照来读：那一轮 CI 在 ubuntu runner 的 dev profile 下读到 `+0.498 ms`，
      这是一次读数、不是界；两列各取中位数，噪声足以把 1 ms 量级的差值盖过去、甚至读出负数，
      而负读数同样不能当「更快」的证据。
      **轮询粒度只由上面的退避序列回答** —— 那两个常数与用例
      `poll_interval_backs_off_from_half_a_ms_to_the_cap` 才是「签名器 2–3 ms 退出会被哪一拍抓到」
      的依据。
      表在 dev profile 下取，两列同形可比，不与 release 数字互换。
      **不进门禁**的理由：数字随 runner 的机器与负载变，把「≤ 2 ms」写死进用例等于给某一台 runner
      背书（票 #28 的验收也这么要求）。
  - **写入侧也有上限**：`write_all` 在独立线程里跑，所以载荷超过管道容量而签名器既不读也不退出时，
    主线程仍能按时 kill。每次轮询也看一眼写线程的结果：断管仍归因给退出码/stderr；非断管的
    写入错误一旦观察到就先终止 + 收尸，再报 `signer stdin write: {err}`（`#23` 评论指出的第三处
    漏收尸，`browser.rs` 同形一并修）。子进程退出时写入仍未结束的，按「请求没交全」处理，
    不吃掉 #13 的 `signer exited without reading the request`。
  - **错误分类**：不新增公开变体，仍是 `SodaError::Http`。超时文案为
    `signer timed out after {timeout_ms} ms`（有 stderr 时补 `: {stderr}`），前缀与
    `signer exited...` 可区分；三条冻结文案（`signer exited with {退出码}: {stderr}` /
    `signer exited without reading the request: {stderr}` / `signer stdin write: {err}`）原样保留。
    请求器按同一口径用 `requester` 前缀。
  - **线程收集有宽限，且每个流各自计时（票 [`#26`](https://github.com/sodahub-org/libresoda/issues/26)）**：
    子进程结束/被终止后，工作线程用 1 s 有界等待收集，不是无限 `join`。正常路径它们随管道 EOF
    立即结束；会走满宽限的有两种形态：① 逃出进程组/作业的后继进程攥着管道；② 成功路径上自愿
    驻留、且继承了 stdout/stderr 的后继进程（`release` 不杀它）—— 审计（#31 评论）用
    `cat >/dev/null; ( sleep 2; echo alive > 标记 ) & exit 0` 实测过这一形态：调用方等满宽限，
    2 s 后 helper 照样写下标记。目的是不让调用方被重新锁死。宽限只保证调用方回来，不回收卡在
    阻塞读写上的线程（std 无法从外部中断它们）；超时路径只等 stderr 一个宽限，不再等写线程，
    stdout 一个字节也不交回。写线程、stdout、stderr **各自从「开始收它」起算 1 s**（#26 之前
    三个流共用一个截止时间，写线程被 helper 攥住吃掉整段宽限时，stdout/stderr 拿到 0 ms），
    成功路径最坏等 3 s。**宽限到点时交出已经收到的部分**：读线程按 8 KiB 分块把读到的字节
    送出去，不攒到 EOF；收集方到点就把已收到的块拼起来交回（`collect_stream`）。一个字节都
    没收到（或没有这个管道）时仍按空输出处理。所以「先写标记/回包、写端被 helper 攥住」不再
    表现为空输出 —— 超时错误里带得出 stderr 上写的标记（超时路径只收 stderr），请求器在宽限
    内收全的回包也能解析成功（没写完的仍是解析失败），代价是等满被攥住的那几个流的宽限；
    两条流同时被攥住时成功路径多等 2 s（stdout/stderr 各一个宽限）。8 MiB 上限照旧（超出继续
    读走但丢弃，见「输出上限」）。后继进程要驻留最好仍自己关掉或重定向继承的 stdout/stderr。
  - **`wait()` 本身没有时限（残余边界 ⑦）**：`SIGKILL` / `TerminateProcess` 对卡在不可中断
    内核调用里的进程不会即时生效，`child.wait()` 仍会一直等 —— 这条与 `#23` 同形，不是本票引入，
    但本票的「再补一次 `Child::kill()`」以「信号落得下去」为前提，前提不成立时它不构成等待上界。
  - **Stdio 归属**：`child.stdin` 移入写线程，写完即 drop（子进程靠 EOF 判断请求读完）；
    stdout/stderr 移入排空线程；主线程持有 `Child` 与进程树容器（Windows 的作业句柄），
    负责终止与 `wait` 收尸。
  - **输出上限**：stdout/stderr 各最多留 8 MiB，超出部分继续读走（排空）但丢弃。管道是
    「按对端产出的量无限增长」的来源（AGENTS.md 内存安全铁律 2）；正常签名回包远小于这个数。
  - **请求器的等待上限**：`CommandRequester` 新增 `timeout_ms` 字段与 builder，默认
    `240_000 ms`（`tools/qishui-signer/signer-server.mjs` 的 fetch 上限是 180 s，再留页面导航余量）。
    这是给公开 struct 加字段（原本只有 `program`/`args`），外部用结构体字面量直接构造的代码
    需要改用 `new`/`timeout_ms`；仓内没有这种用法。
  - **SIGPIPE 前提**：`write_all` 断管返回 `Err(BrokenPipe)` 而不是把进程打死，前提是宿主忽略了
    SIGPIPE（Rust runtime 默认 `SIG_IGN`）。本仓的 Rust 消费方恒成立；库内不改信号处理。
    将来支持 `cdylib`/FFI 或非 Rust 宿主时必须重新确认这条前提，不能默默继承。
  - **测试（票 [`#29`](https://github.com/sodahub-org/libresoda/issues/29) 收口余量与忙等）**：
    `tests/signature_tests.rs` —— 2 MiB 载荷 + `sh -c 'exec sleep 30'`（写入侧与等待侧同时到点，
    200 ms）；2 MiB 载荷 + 探针先打 stderr 标记再 `exec sleep 30`（2 s，超时错误要带回标记）；
    128 KiB 合法回包的成功路径（`command_signature_drains_large_response`，证明 stdout 被并发
    排空：没有读线程时子进程写满约 64 KiB 就阻塞，只能等到超时）。探针标记放在大块输出之前、
    驻留改用 `sleep`：慢机/抢核下不再因为「256 KiB 还没写完」而在时限前没打标记，也不再占满
    一个核。排空证据因此从超时用例移到成功用例，不与时限捆绑。旧用例在同一条里同时压住
    2 MiB 写入与 256 KiB stdout；现在拆成「写入阻塞」（2 MiB + 不读 stdin 的超时用例）与
    「stdout 排空」（128 KiB 成功用例）两个方向，各自有证据。
    `tests/browser_tests.rs` 十条 —— 非 0 退出、断管归因、两条超时（200 ms 的 `exec sleep 30`；
    2 s 的标记先行 + `exec sleep`）、128 KiB 回包完整解析，以及票 #25 的三条：`sh` 用 `sleep 30 &` 拉起一个继承 stdout/stderr 的
    后台 helper 后驻留到超时 —— 写端没关是 helper 活着的唯一证据；整棵树被终止时两个写端都
    关掉，读线程立刻拿到 EOF，探针写下的标记随之交回。票 #26 起「标记存在」不再充分（宽限到点
    也会交回已读到的部分），判据是**标记存在 + 返回时间**：时限 2 s 不含宽限，只杀直接子进程时
    还要多等 1 s（约 3 s），阈值取 2.5 s。Unix 与 Windows 同一份用例；Windows 侧没有另写 pid
    检查（`kill(pid, 0)` 是 Unix 语义），树是否真的终止就靠这条时间断言。
    Unix 另有一条从 pid 文件用 `kill(pid, 0)` 确认 helper 在超时返回后消失；第三条走成功路径 ——
    子进程交完回包就退出，后台 helper 继承着 stdout 在 2 s 后写标记，断言调用方回来时它仍活着
    （钉住 `release`：Windows 上清标志失败会让 `Job::drop` 把它带走，这条用例会红）。票 #32 再加
    一条（Unix）：python3 直接子进程先 fork 一个留在原组的 helper，再 `setpgid` 把自己挪进测试
    进程的组 —— 组杀只打到 helper 却照样返回 0；修复前 `terminate()` 的 `wait()` 会一直等到它
    自然退出（8 s 看门狗把无界等待变成失败），修复后正常报超时，并从 pid 文件用 `kill(pid, 0)`
    确认直接子进程已消失。`python3` 是这些 Unix 用例额外要的解释器（`sh` 没有 `setpgid` 内建），
    只在 Unix 上跑。票 #26 再加一条（Unix）：python3 直接子进程先 fork 一个 helper，helper
    `setsid()` 逃出进程组并攥着 stderr 睡 6 s；直接子进程先往 stderr 写标记再驻留到超时。旧实现
    拿不到 EOF 就把缓冲整块丢掉，超时错误里没有 stderr 标记；现在宽限到点交出已收到的部分，
    断言 `requester timed out` 里带得出 `marker-before-timeout`。
    `src/soda/child.rs` 十一条单元用例（其中一条只在 Windows 上编译、两条只在 Unix 上跑）—— 钉 8 MiB
    收集上限（超出字节读走但丢弃）、钉票 #26 的两条：宽限到点交出已读到的部分（读线程故意拖过
    宽限才给 EOF，并断言 1.5 s 内返回 —— 等 EOF 的实现要到 2 s 才回）、写线程被 helper 攥住时
    stdout/stderr 仍各自拿到宽限（旧实现两者都是 0 ms；
    这条用 python3 fork 出继承 stdin 的 helper，标记延迟与重写窗口由宽限常数推出 —— POSIX 会把
    非交互 shell 后台列表的 stdin 接到 `/dev/null`，那样写线程根本卡不住）；钉票 #28 的退避序列 0.5 → 1 → 2 → 4 → 8 → 10 ms、钉「到顶不再涨」
    （所以超时那一拍宽限仍与 `#23` 一致）、票 #29 注入一个非断管写入错误钉 `ChildError::Stdin`
    （Unix 另有一条用 pid 确认早退路径真的终止并回收），以及票 #32 的四条 attach 收场：已退出的
    子进程不算 `Spawn` 失败、还活着的子进程 attach 失败必须报 `Spawn`（并断言已终止收尸）、`run`
    端到端在 attach 失败且子进程活着时必须报 `Spawn`（钉调用点：吞掉返回值会走到
    `StdinUnavailable`），Windows 上再真调一次 `AssignProcessToJobObject`（对已退出的进程）钉住
    「确实回错误 5、且收场为非致命」—— 竞态窗口没法稳定构造，钉的是窗口的结果；判定与终止一起
    放在 `attach_or_abort`，用例直接喂 attach 结果，不伪造 Win32 调用。
    全部离线，超时用例时限 200 ms–3 s（还有 1 s 线程宽限），两条大回包用例的子进程上限都是 5 s，
    驻留用例用 5 s 看门狗、移组与排空成功用例用 8 s、#26 的标记用例 3 s 超时 + 1 s 宽限、看门狗
    8 s，写线程卡住用例约 2.5 s、看门狗 5 s；需要防挂住的计时用例（请求器大回包成功
    用例除外，它由库内 5 s 上限兜底）都把调用放进带 `recv_timeout` 的线程里，库一旦退回无界
    等待就是 3–8 s 内失败而不是挂住，不拖慢 `cargo test`。票 #29 把三条进程树相关用例（含票
    #32 的移组用例）的时限从 500 ms / 1 s / 1.5 s 放宽到 2 s / 2 s / 3 s，并给 pid 文件读取加了 2 s 有界
    重试：启动 `sh`/python、fork helper、写 pid/标记原先都要挤在 1.5 s 内，抢核时会先超时、
    失败原因变成「标记/pid 没写出来」。`RESIDENT_PROBE_SCRIPT` 不 fork 子进程（标记用 shell 内建
    `printf` 写出，`exec sleep` 把 shell 换成 `sleep`），测的是写入/等待与直接子进程的关系；
    进程树探针里的 `sleep 30 &` 正是被测的 helper（fork 是它的语义），成功路径的排空用例用
    `cat` 读干净 stdin（它在回包前退出，不参与排空断言）。
    进程树由上面四条专项用例覆盖。
  - **`signer stdin write: {err}` 的可测边界（票 [`#29`](https://github.com/sodahub-org/libresoda/issues/29)）**：
    真实管道到不了这个分类 —— 读端关闭时 `write` 只回 `EPIPE`（Rust 默认忽略 SIGPIPE，映射成
    `ErrorKind::BrokenPipe`，走「断管归因给退出码/stderr」那条），其它非断管写入错误没有稳定、
    跨平台的构造办法。因此用两层 seam 钉住：(1) `child::run_with` 的写入参数由用例注入
    `io::Error::other("injected write failure")`，断言分类为 `ChildError::Stdin` 且原始错误原样
    向上（`run_reports_non_broken_pipe_write_error_as_stdin`）；(2) `signature` / `browser` 各一条
    单元用例直接喂 `ChildError::Stdin`，断言冻结文案 `signer|requester stdin write: {err}` 原样
    保留。`sign()` / `request()` 到文案的剩下一步只是 `map_err(map_child_error)` 的直连；要端到端
    走通得给公开类型加测试专用入口，代价大于收益。端到端能走到的是它的反面：现有断管与提前退出
    用例断言 `stdin write` **不出现**，防止分类漂移。Windows 侧另有非必需 CI job
    `windows / clippy, test`（`windows-latest`；fmt 只在 Ubuntu 跑，rustfmt 输出不分平台），
    Job Object 代码因此至少被编译并由上述用例执行到；它不动必需检查的名字
    （`fmt / clippy / test`），是否必需由分支保护配置决定，本仓无法从代码侧验证。

* **签名错误的透传（`soda::signature` / `download` / `stream`，上游无对应）**：实现票
  [`#36`](https://github.com/sodahub-org/libresoda/issues/36)。把「没配置签名器」与
  「签名器已配置但调用失败」拆开：

  - `apply_stream_signature` 由 `Option<String>` 改成 `Result<Option<String>>`：没配置
    provider、provider 明确回空（`NoopSignature`）或只回请求头时仍是 `Ok(None)`
    （语义是「URL 没被改写」，不是「没签名」）；provider 的 `sign()` 返回 `Err` 时上抛，
    文案保证以 `signer` 开头。提供者已经以 `signer` 开头的文案原样保留，其余补
    `signer error: ` 前缀。`fetch_pc_track_v2` / `pc_post_json` 用 `?` 传播，**不再发
    未签名请求** —— 影响所有 App 端点调用（取流与收藏/歌单/推荐流/播放上报等写操作）。
  - `HttpSignature` 的非 2xx 改走新的 `http::post_with_status`（4xx/5xx 也交回状态码、
    最终 URL、响应头与有上限的响应体）。错误形状为
    `signer error: http request failed: status {code} ({final_url}); headers: […]; body: …`：
    保留了旧的 `http request failed: status …` 子串，头按名字排序以便复现。只保留
    `Retry-After` / `Content-Type` / `Deprecation` / `Sunset` / `Allow` 这几个与处置相关的
    头，URL 查询参数脱敏成 `<redacted>`（可能带签名服务 token；非 2xx 与连接拒绝/超时
    两条路径都脱敏）；头值截到 200 字符、体
    截到 4096 字符；回包读取另有 1 MiB 硬上限。**非 2xx 超限仍保留状态码/头，只截断体并
    标 `...(truncated)`**；2xx 超限直接报签名故障。普通接口的非 2xx 行为不变（仍由
    `post_bytes` 折成一句错误）。`post_bytes` 与本函数共用 `send_post`/`response_headers`，
    UA/超时/头的改动只有一处。
  - `HttpSignature::parse_response` 的 `ok:false` 文案追加 `[code=…]` 与
    `[retry_after_seconds=…]`（数字与数字字符串都认）；传输层失败、请求编码失败也补
    `signer error:` / `signer request encode:` 前缀（直接调用 `HttpSignature::sign` 的
    调用方同样能判出签名故障）。`HttpSignature` / `CommandSignature` 回**空签名**
    改为 `signer error: empty signature response`：配了远程或子进程签名器却等于没签，
    不能悄悄改发未签名请求（当时 `NoopSignature` 与自定义 no-op 仍按未签名继续；
    票 #39 起自定义 no-op 必须显式声明，见下一条）。
    前缀补写只保留 `Json` 变体；`Api` / `InvalidInput` / `Io` 等统一成 `Http` ——
    `Api` 的 Display 会带 `status_code=` 前缀，无法满足「以 `signer` 开头」的判定。
    `ok:false` 的等待时长从回包体读（libmssdk 头/体各写一份；2xx 分支只拿到体）。
    `CommandSignature` 的解码/编码失败
    文案由 `sign request encode` / `sign response decode` 改成
    `signer request encode` / `signer response decode`（与 `HttpSignature::parse_response`
    对齐，sodam 的失败分类按 `signer` 判定）。
  - 新增 `SodaError::is_signer_failure()`：判据是文案**以 `signer` 开头**（签名链路每层
    都保证这一点；不用「包含 signer」是为了不把引用了签名器地址的普通 HTTP 错误误判成
    服务故障）。`SodaError` 的形状**没改**（仍不新增变体）；结构化错误类型
    （状态码/头/体作为字段）不在本票范围，等有消费方时另开票。
  - **签名故障优先于所有回退**：即使 web 侧有完整（但非无损）的流、或手里有旧缓存地址，
    App 端点签名失败也返回 `Err`。只报「web 侧只有试听」会漏掉这些路径，上层就无法把
    签名服务故障与曲目权益分开（sodam #103 的预取暂停也依赖它）。因此
    `is_vip_account` 的探测回退在签名故障时返回 `Err`，而不是把账号误判成非会员。
  - `download::resolve_download_info`：App 端点返回签名故障时直接 `Err`，不再因为 web
    侧有预览流就返回 `Ok`；`get_download_info` 的 `resolve_with_cache_fallback` 也不再拿旧缓存把签名
    故障盖掉。非签名故障（例如 PC 端点 500）仍按旧规则回退到 web 试听（`Ok + is_preview`）
    或手里的旧地址。「签名成功但服务端只给试听」保持 `Ok + is_preview`，不误判成故障。
    取数函数做成 `resolve_download_info_with` 的闭包参数，离线用例可注入 App 端点结果
    而不联网。`fetch_song_detail`（`Parse` / 详情主入口）同样传播签名故障：否则
    `parse` 会返回一条没有新流的歌曲，签名故障在主入口上又看不见了；非签名取流失败
    仍保持上游的可选补全语义（返回元数据）。
  - `StreamAccessReport` 新增公开字段 `signer_failed: bool`（结构体级
    `#[serde(default)]` 已覆盖它）：`app_error` 继续保留原文，但签名故障不再只是文案
    备注；`build_hint` 优先给出「签名器调用失败（不是曲目权益问题）」，且**不**把
    `app_error` 原文拼进这条可直接展示的文案（它可能带上完整回包体），细节留给字段。
    这是**对外
    结构体加字段** —— 外部用结构体字面量且不带 `..Default::default()` 的代码需要补
    字段；该结构体本来就以 `Default` 为构造入口，仓内与 sodam 都不受影响（票 #36 要求
    把签名故障从纯文案提升为可判分支，这是最小改法）。
  - **测试**：`src/soda/download.rs` 八条（App 端点整曲 / App 端点试听 / 签名故障不透传
    web 试听 / 非签名故障仍回退 / 旧地址不盖签名故障 / 旧地址仍用于非签名故障 / 成功
    解析优先于旧地址 / 无 Cookie 不请求 App 端点）；`src/soda/signature.rs` 三条（无
    provider 不变、provider 失败带稳定前缀、URL 脱敏（userinfo/查询/fragment、大小写
    scheme、`]` 出现在查询值里））；`src/soda/track.rs` 四条（签名故障从详情主入口上抛、
    非签名失败仍返回元数据、成功结果写回歌曲、签名失败后零次 App POST）；`src/soda/stream.rs`
    三条（`check_stream_access`
    把签名故障标进 `signer_failed`、非签名故障不标、hint 不写成会员权益）；
    `src/soda/account.rs` 一条（签名故障不被当成缺权益）；`src/error.rs` 一条（判定看
    开头，不看正文里是否出现 signer）；`tests/signature_tests.rs`
    九条（非 2xx 保留状态/头/体、非 2xx 超长体保留状态并标截断、`ok:false` 保留
    code/retry_after（含字符串形式）、空签名回包报错、2xx 超长回包报错、连接拒绝、超时、
    `fetch_pc_track_v2` 传播签名失败且不走网络、远程 5xx 端到端）。全部离线，无新依赖。

* **签名错误透传收尾：非 2xx 响应体脱敏（`soda::signature`，上游无对应）**：实现票
  [`#38`](https://github.com/sodahub-org/libresoda/issues/38)，#36 合入时记录的非阻断后续。
  `http_signature_failure_message` 的响应体此前按原文截到 4096 字符就拼进错误文案；
  反代/网关错误页常回显请求行或请求头，签名地址的 `?token=…` 会随 body 进
  `SodaError` → `StreamAccessReport.app_error` → 日志。现在 body **先脱敏再截断**：
  先过 `redact_urls_in_text`（回显 URL 的 userinfo/查询/fragment 整体去掉），再由
  `redact_bare_credentials` 兜底 URL 之外的裸 `token=` / `Bearer` 令牌（大小写不敏感，
  值读到空白/`&`，末尾闭合符原样补回；`bearer` 后不跟空白不算令牌，`bearers` 不误伤）。
  先截断再脱敏会把 token 留在前 4096 字符里，顺序不能反。只作用于错误文案，不改服务端
  回包本身；状态码、`Retry-After` 等处置头与 body 其他内容仍可读。两个脱敏函数只
  lowercase 一次 + 单向游标（共用 `next_marker`），标记密集或某类标记缺失时仍是 O(n)，
  不在同步签名的错误路径上放大 CPU（CodeRabbit 安全审查返修；此前每轮重 lowercase 剩余
  后缀是平方级）。结构化 `SodaError::Signer` 变体不在本票范围（破坏性变更，另票）。**测试**：
  `tests/signature_tests.rs` 四条（body 回显 URL 查询 token、body 里的 Bearer/裸 token
  大小写不敏感、超长 body 先脱敏再截断仍无 token、超长 token 脱敏缩短 body 后其后的
  诊断内容仍存活——最后一条用「先截断再脱敏会切掉它」锁住顺序本身）；
  `src/soda/signature.rs` 两条（兜底边界：`&` 分隔、闭合引号、`bearers` 不误伤、空值、
  多空白；密集标记下 token/Bearer/URL 逐个全脱敏、诊断尾巴保留）。全部离线，无新依赖。

* **签名错误透传收尾：自定义 provider 回空签名的口径（`soda::signature`，上游无对应）**：
  实现票 [`#39`](https://github.com/sodahub-org/libresoda/issues/39)，#36 合入时记录的
  第二条非阻断后续。此前 `apply_stream_signature` 对任意 provider 的
  `Ok(SignResponse::default())` 都返回 `Ok(None)`，配错的自定义 provider 会静默改发
  未签名请求。口径选票面方案一：在 `apply_stream_signature` **统一兜底**（内置
  `HttpSignature` / `CommandSignature` 原有的空回包检查保留，直接调用 `sign()` 的
  公开路径仍报错；删掉它们不在本票范围），`SignatureProvider` 新增默认返回 `false`
  的 `allows_empty_signature()` 作为可判定的显式 no-op 标记，不按 `name()` 字符串猜。
  `NoopSignature` 与 `CapturedSignature` 覆写为 `true`（抓包回填是用户显式给的静态值，
  可能整体为空，沿用既有「不签名」语义）；其余 provider（包括第三方自己实现的 no-op）
  回空签名都会报 `signer error: empty signature response`，要保留旧行为必须显式覆写
  该方法。空签名文案抽成 `empty_signature_error()` 一处，三处共用防漂移。**测试**：
  `src/soda/signature.rs` 两条（自定义 provider 回空 → 报错且请求头原样保留；
  `NoopSignature` / `CapturedSignature` 回空 → `Ok(None)`）、`src/soda/track.rs` 两条
  （空签名后零次 App POST、签名成功时闭包确实被调用）；既有「未配置 provider」用例
  保持通过。全部离线。

* **签名器 HTTP 调用有界重试（`soda::signature` + `http`，上游无对应）**：实现票
  [`#57`](https://github.com/sodahub-org/libresoda/issues/57)。`HttpSignature` 新增公开
  字段 `retries`（默认 1）与 builder `retries(n)` / `without_retries()`。
  **这是一处源码级破坏**：`HttpSignature` 的字段全 `pub`、又没有 `Default`，外部若有
  结构体字面量构造，加字段会让它编译失败。仓内、`examples/` 与 sodam 都只用
  `new()` / `from_env()` 加 builder，实际没有受影响方；这里仍按公开 API 变更记录，
  而不是当作无破坏的加法。
  - `sign()` 改为 `sign_once()` + 有界循环：可重试的失败带等待时长再打一次，
    不可重试或次数用完就交回**最后一次**的错误 —— 文案形状与 `signer error:` 前缀不变，
    `is_signer_failure()` 不受影响。
  - 分类只读结构化事实：`non_2xx_retry_delay`（仅 429/5xx，且 body 的 `code` 不在
    `INVALID_REQUEST` / `UNAUTHORIZED` / `SIGNER_UNAVAILABLE` 里；退避先看
    `Retry-After` 头，头没有或认不出（HTTP-date）就用 `body_retry_seconds` 读 body
    的 `retry_after_seconds` / `retry_after`，都没有才用 200ms）、
    `ok_false_retry_delay`（仅 `BUSY` / `RATE_LIMITED`，等待时长与上一条共用
    `body_retry_seconds`）。两者都封顶 2s（`cap_retry_delay`）。
    传输层失败走固定 200ms。**不**从错误文案反解析（那里已脱敏并截断）。
  - `http::post_with_status` 不再把「2xx 超 1 MiB」折成错误，改为照常交回并置
    `body_truncated`，由 `sign_once` 判成不可重试的签名故障。这样「传输层失败可重试」
    与「2xx 超限不可重试」在调用方分得开；`MAX_POST_RESPONSE_BODY` 因此改为
    `pub(crate)`。非 2xx 超限行为不变。
  - 非 2xx 的 401 / body `code=UNAUTHORIZED` 现在也带 `QISHUI_SIGNER_TOKEN` 提示
    （此前只有 2xx `ok:false` 那条带）。提示文案抽成 `UNAUTHORIZED_HINT` 一处。
  - 重试是 `std::thread::sleep`，同步阻塞：与既有 `sign()` 的同步签名一致，不引入
    新依赖、不改 trait。`PORTING.md` 的「库内不重试、不等待、不睡眠」口径作用域限定为
    下载与续传层，本调用是另一条路径（已在那一节写明理由）。
  - `HttpSignature::retries` 由 `MAX_SIGNER_RETRIES`（8）夹紧：调用方填一个很大的数
    也不会让一次签名无限重打。次数之外还有整轮总预算 `MAX_SIGNER_RETRY_BUDGET`
    （30s）：发起一次重试前检查「已花时间 + 这次等待」够不够，`sleep` 醒来后再复查
    一次（线程可能睡过头），到点就交回最后一次的错误。判断抽成 `retry_allowed` /
    `budget_spent` 两个纯函数，单测能钉住 `<` 与 `<=`、漏加 `delay` 这类错误。
  - **测试**：`tests/signature_tests.rs` 十三条（传输失败一次后成功且计数 = 2、尊重
    `Retry-After: 1` 的间隔 ≥ 950ms、永久错误码只请求一次、401 只请求一次且带 token
    提示、重试耗尽交回最后一次的文案（两次回包刻意不同，防「返回第一次」也能过）、
    `Retry-After: 60` 退避落在 1.9s~2.8s、
    `BUSY` 重试成功、`INVALID_REQUEST` 不重试、`without_retries()` 只请求一次、
    2xx 超限 / 空签名 / JSON 解不开 / 非 `BUSY` 的 `ok:false` 各只请求一次）；
    脚本化服务器在脚本用完后继续记账并回合法签名，好让「不该重试却重试了」既能被
    计数看见、也会让 `expect_err` 因第二次成功而失败。既有一次性服务器用例全部显式
    `.without_retries()`，继续钉住各自的失败形态。`src/soda/signature.rs` 六条纯函数
    用例（默认重试数与 builder 夹紧、`Retry-After` 解析与封顶、
    `BUSY`/`RATE_LIMITED` 判定、429/5xx 与永久错误码判定、头缺失时读 body 的
    `retry_after_seconds` / `retry_after` 且同样封顶、整轮预算的边界与睡醒复查）。
    全部离线。

* **`Track.vocal` 纯音乐标记（`soda::types`，上游无对应）**：实现票
  [`#60`](https://github.com/sodahub-org/libresoda/issues/60)，供
  [`sodahub-org/sodam#412`](https://github.com/sodahub-org/sodam/issues/412) 使用。
  上游 Go `sodaTrack` 没有 `Vocal` 字段；Rust 侧 `Track` 新增 `pub vocal: i64`，
  缺失、`null` 或非整数都按 `0` 处理（`deserialize_vocal`），避免一首歌把整页解析搞挂。
  `track_v2` 与 `seo_track` 共用 `Track`，`TrackV2Response::primary_track()` 直接带出。
  官方客户端用 `vocal == 2` 判纯音乐，普通歌曲为 `1`。**公开 API 变更**：`Track` 是公开
  结构体，外部若用结构体字面量且不带 `..Default::default()` 构造，需要补 `vocal` 字段；
  仓内与 `examples/` 都走 `Default` / 反序列化，sodam 侧只读 `primary_track().vocal`，
  实际没有受影响方。**测试**：`tests/offline_tests.rs` 两条
  （`parse_track_v2_response_reads_vocal_and_defaults_to_zero`：含 `"vocal": 2` 的
  `track_v2` 响应解析为 `2`，缺字段 / `null` / 小数默认 `0`，字符串 `"2"` 解析为 `2`；
  `parse_seo_track_response_reads_vocal`：`seo_track` 响应里的 `Track.vocal` 同样能解析）。
  真机结论见 `docs/CLIENT-API.md`。

## 未移植项

> **客户端能力（上游 `music-lib` 完全没有，2026-09-15 照官方客户端 IDL 补齐并真机验证）**：
>
> | 模块 | 能力 | 实测状态 |
> | --- | --- | --- |
> | `feed.rs` | 推荐流 / 听歌模式（类型化 `FeedModeResponse`、`DiscoverMixResponse`） | ✅ 45 场景 / 10 block |
> | `playlist_edit.rs` | 创建/改名/删除歌单、加删歌、排序、敏感词检查 | ✅ 全链路 |
> | `collection.rs` | 收藏/取消（单曲/歌单/专辑/艺人）、我收藏的（混合列表+艺人） | ✅ 写 + 回读对照 |
> | `playback.rs` | 最近播放 读/写/删、播放统计 `media-stats` | ✅ 写→读→删 |
> | `artist.rs` | 艺人详情 / 单曲 / 专辑 | ✅ 均有数据 |
> | `album.rs`（新增函数） | `fetch_pc_album_detail`（PC 专辑详情） | ✅ `album_info`+`tracks` |
> | `search.rs`（新增函数） | `suggest` / `suggest_words`（联想、热搜） | ✅ 10 / 6 条 |
> | `quality.rs` + `Soda::set_quality_preference` | 音质档位偏好（best/lossless/highest/medium/low） | ✅ 4 档切换 |
> | `media_ref.rs` | 写操作媒体引用 `{id,type}` | — |
> | `util::Params::add` | Go `url.Values.Add` 语义（数组参数=重复 key） | ✅ 客户端一致 |
>
> 已知未闭环：`collected_mixed` 空列表语义（已处理）、`media-stats` 完整参数表、
> MFA 闭环（见上文未移植项第 1 条）。功能级用法与坑见 [`CLIENT-API.md`](CLIENT-API.md)。
> 全部在真实账号上跑通：创建歌单→加歌→回读→删歌→改名→删除、
> 喜欢→回读校验→取消喜欢、`feed/mode` 45 个场景、`discover/mix` 取流、
> 最近播放写入→回读→删除、联想词 10 条、音质按偏好切换。

按「会不会挡住用户」排序：

1. ~~**MFA 二次验证闭环**~~：✅ 已用另一条路径闭环——官方验证组件在用户浏览器
   里运行、网络请求经本地桥接路由回签名页上下文代发，完成后带 `biz_params`
   重发确认（详见 `QR-LOGIN.md`「二次验证闭环」）。上游的纯 HTTP 短信路径
   （`send_code` → `validate_code`，含 `upsms/verify` 兜底，约 250 行）作为
   可选的「应用内输码」增强仍未移植，不再阻塞登录。
2. **passport 抓包参数回填**（`sodaLoadCapturedParams` / `applySodaCaptured*`，配
   `SODA_QR_USE_CAPTURE_PARAMS` 开关 + 抓包文件）。注意与 `signature::CapturedSignature`
   不是一回事：后者只是把抓到的 `msToken`/`a_bogus`/请求头原样回填。
3. **轮询退避状态机**（`sodaQRPollAllowed` / `sodaQRPollForget` / `sodaQRPollBackoff` /
   `sodaThrottledResult`）：现状是固定冷却 5s + 复用上次结果，长期轮询不如上游稳。
4. **`soda/login_test.go` 的 13 个离线用例**：限流退避、MFA 字段提取、表单形状、
   错误文案等断言目前没有对应测试。
5. **本地二维码渲染工具**（`login_debug_test.go` 里 341 行 Go，纯调试辅助）：
   `newQRMatrix`、`addQRFinder`、`qrRSGenerator`、`qrSVG`、`writeLocalQRCodeFiles` 等。
   `create_qr_login` 已经返回服务端下发的二维码图片（base64）与可直接渲染的扫码 URL，
   任何二维码库都能画，所以优先级最低。

**关于运行时的外部依赖**：扫码流程默认直连 HTTP（不需要 Chromium）；Chromium 只在
需要 `a_bogus` 时才用得上，而且它只能补 web 侧签名——应用级 `X-Helios`/`X-Medusa`
由 `signature` 模块的签名提供者（libmssdk / 抓包回填 / 本地桥）负责。细节见
[`QR-LOGIN.md`](QR-LOGIN.md)。

## 签名器 URL 与搜索凭据（2026-11）

搜索现在会带着 Soda Cookie、设备身份和关键词去请求签名器，签名契约要求完整请求头，
因此**签名器本身必须受信**。`SignatureProvider::exposes_credentials_over_plain_http()`
默认 `false`；`HttpSignature` 对非本机 `http://` 返回 `true`，搜索在任何序列化/发送前
拒绝该配置，只放行本机回环 HTTP 与 HTTPS。`HttpSignature::sign` 也会先解析并校验
signer URL，非法 URL 或远端明文 HTTP 直接报 `signer error:`。

这是“库不静默降级”的延伸：签名器已配置但签名失败/缺 `x-helios`/`x-medusa` 时，
搜索返回签名错误，不会改发未签名请求假装“没有结果”。

## 如何同步上游

```bash
curl -sSL https://codeload.github.com/guohuiyuan/music-lib/tar.gz/refs/heads/main \
  | tar xz -C /tmp --strip-components=1 --one-top-level=music-lib
diff -ru /tmp/music-lib-reference/soda /tmp/music-lib/soda
```

按 diff 更新 Rust 实现 → 跑 `cargo test`（含 `-- --ignored` 若你有 Cookie）→
更新独立的 `/tmp/music-lib-reference` 工作副本 → 更新本文档顶部"上游版本"表。
