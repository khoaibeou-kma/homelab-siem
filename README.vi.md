# Homelab SIEM (Tiếng Việt)

SIEM mini cho homelab, dựng hoàn toàn từ mã nguồn mở, điều khiển bằng `make`, chất lượng
portfolio: luật Sigma thật, log chuẩn ECS, dashboard, CI, và trình mô phỏng tấn công an toàn
chạy trên localhost.

> **Phạm vi & đạo đức:** mọi "tấn công" trong dự án đều được sinh trên máy/container của chính
> bạn. Không bao giờ trỏ các công cụ này vào hệ thống bạn không sở hữu.

## Kiến trúc

- **Vector** thu thập log (auth/syslog Linux, Docker, syslog router qua UDP/TCP 5514, JSON
  injection, Winlogbeat ghi JSON để Vector thu thập) và chuẩn hóa theo **ECS**.
- **OpenSearch single-node** (heap 4GB, TLS demo, chỉ lắng nghe 127.0.0.1) + **Dashboards** có
  dashboard import tự động.
- **Detection engine** Python chạy định kỳ, parse luật bằng **pySigma**, ghi cảnh báo vào
  `alerts-*`, gửi webhook Discord/Slack/Telegram.
- **ISM** tự xóa index cũ theo ngày + giới hạn tổng dung lượng.

## Chạy nhanh (5 phút)

```bash
make setup     # tạo .env, cài công cụ và khởi động stack
```

Mở địa chỉ Dashboards mà lệnh in ra (mặc định <http://127.0.0.1:5601>).
Đăng nhập `admin` với giá trị `OPENSEARCH_ADMIN_PASSWORD` trong `.env`.
Nếu được hỏi tenant, chọn **Global**. Khi stack vẫn chạy, thực hiện:

```bash
make verify    # kiểm tra log và cảnh báo mới của cả 13 luật
```

Dùng `make down` khi hoàn tất. Lệnh này giữ nguyên dữ liệu. Xem
[yêu cầu cài đặt theo hệ điều hành](README.md#requirements).

### Đưa log THẬT vào

- **Router**: cấu hình `SYSLOG_BIND_IP`, chạy `make lan` rồi trỏ tới
  `<IP-máy>:5514` (UDP) — log router sẽ xuất hiện trong `logs-network-*`
- **Máy Linux khác**: thêm `*.* @<IP-máy>:5514` vào `/etc/rsyslog.d/99-siem.conf`
- **File log Linux**: copy `auth.log`/`syslog.log` vào `./data/logs/` (tên
  `linux-auth.log`/`syslog.log`) — Vector tự đọc
- **Windows host**: cài Winlogbeat + Sysmon theo `docs/windows-agent.md`

### Truy cập từ máy khác (tùy chọn)

`make remote` mở giao diện Dashboards qua HTTPS với chứng chỉ tự ký. Mặc định
gateway chỉ nghe trên loopback. Nếu cần truy cập LAN, xem
[hướng dẫn cấu hình giao diện riêng](docs/OPERATIONS.md#optional-collection-and-access).

## Thêm luật / nguồn log

Xem mục tiếng Anh phía trên (quy trình giống hệt, code comment bằng tiếng Anh để chuẩn GitHub).
Tóm tắt: copy 1 file trong `rules/sigma/`, giữ field ECS, chạy `gen_fixtures.py`, sửa 2 fixture,
rồi `make test` và `make verify` khi stack đang chạy.

## Sự cố thường gặp

- Docker không chạy sau khi bật WSL2/Virtual Machine Platform → **khởi động lại máy**.
- `wsl` lỗi `REGDB_E_CLASSNOTREG` → cài WSL MSI từ GitHub microsoft/WSL.
- Dashboard trống → xem `docker compose logs vector`; log đầu tiên xuất hiện sau ~1 phút.
- `make simulate` ít luật kích hoạt → kiểm tra lookback/cooldown trong `.env`.

## License

MIT. Bảo mật: [SECURITY.md](SECURITY.md).
