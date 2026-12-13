# Kế Hoạch Triển Khai: Automated Hardened Web Infrastructure & WAF Defense Lab

**Thời gian bắt đầu:** 12/12/2026  
**Mốc hoàn thành giai đoạn cốt lõi (MVP):** 20/12/2026 (Trước kỳ Technical Assessment – MoMo Talent 2027)  
**Môi trường triển khai:** VMware Workstation Pro (Windows Host) – Ubuntu Server 24.04 LTS  

---

## 1. Mục tiêu của Lab (Objectives)

* **Xây dựng hạ tầng phòng thủ theo chiều sâu (Defense in Depth):** Thiết kế mô hình mạng phân vùng cô lập giữa lớp truy cập quản trị (Bastion), lớp biên tiếp nhận lưu lượng (Reverse Proxy + WAF) và lớp ứng dụng nội bộ (Docker Containers).
* **Tự động hóa Hardening & Kiểm toán cấu hình (Configuration Auditing):** Áp dụng các tiêu chuẩn bảo mật hệ điều hành Linux (CIS Benchmarks) bằng Ansible và sử dụng công cụ kiểm toán (`Lynis`, `OpenSCAP`) để đo lường trước và sau khi hardening.
* **Bảo vệ lớp ứng dụng Web (WAF & Reverse Proxy Tuning):** Triển khai `Nginx` kết hợp `ModSecurity WAF` (OWASP Core Rule Set) để phát hiện, ngăn chặn các kỹ thuật tấn công phổ biến (OWASP Top 10) và thực hành phân tích log để xử lý False Positive.
* **Quản lý lỗ hổng & Tự động hóa xử lý (Vulnerability Management & Triage):** Quét lỗ hổng container image và hệ điều hành bằng `Trivy`, đồng thời viết script `Python` tự động lọc mức độ nghiêm trọng (CVE triage) để theo dõi khắc phục.
* **Chuẩn hóa tài liệu & Phỏng vấn kỹ thuật:** Lưu trữ toàn bộ mã nguồn cấu hình (IaC), script và báo cáo kiểm thử trên GitHub để làm minh chứng kỹ thuật thực tế.

---

## 2. Kiến trúc tổng quan & Phân vùng mạng (Network Architecture)

Hệ thống gồm **02 máy ảo Ubuntu Server 24.04 LTS** trên VMware Workstation để mô phỏng tách biệt vùng quản trị và vùng triển khai dịch vụ:

```text
[Host Machine / Attacker Test]
       │
       ├──(1) SSH (Port 22 - Key Only) ──► [VM1: Bastion Host] (VMnet8 / NAT + VMnet2)
       │                                           │
       │                                  (SSH ProxyJump)
       │                                           ▼
       └──(2) HTTP/HTTPS (80/443) ──────► [VM2: App & Edge Server] (VMnet2 - Host-Only)
                                                   │
                                      ┌────────────┴────────────┐
                                      ▼                         ▼
                           [Nginx + ModSecurity WAF]   [Docker Isolated Network]
                                      │                         │
                                      └───(Internal Proxy)─────► [Web App Container]
```

### Quy tắc kiểm soát truy cập (Firewall / UFW Policy):
* **VM1 (Bastion Host):** Chỉ mở cổng SSH (`22`) từ IP của máy Host, vô hiệu hóa đăng nhập `root` và mật khẩu, bật `Fail2Ban` chống brute-force.
* **VM2 (Web & App Server):** Chặn hoàn toàn kết nối SSH trực tiếp từ bên ngoài; chỉ cho phép kết nối SSH từ IP nội bộ của `VM1 (Bastion)` và chỉ mở cổng `80/443` cho lưu lượng đi qua `Nginx + ModSecurity`.
* **Docker Internal Network:** Container ứng dụng web không expose cổng trực tiếp ra card mạng ngoài (`127.0.0.1` hoặc internal bridge network), chỉ nhận traffic từ `Nginx`.

---

## 3. Phạm vi thực hiện (Scope of Work)

Để đảm bảo tiến độ 9 ngày nhưng vẫn giữ chiều sâu kỹ thuật, phạm vi được chia làm **2 phần rõ ràng**:

### Phần A: Phạm vi cốt lõi (Bắt buộc hoàn thành trước 20/12/2026)
1. **Dựng hạ tầng & Phân vùng mạng:**
   * Cài đặt 02 VM Ubuntu Server 24.04 LTS trên VMware (`bastion-01` và `web-edge-01`).
   * Cấu hình SSH key-based authentication, `ProxyJump` qua Bastion và luật firewall `ufw` trên cả hai node.
2. **Linux Hardening & Auditing:**
   * Chạy quét baseline ban đầu bằng `Lynis` (ghi nhận Hardening Index trước khi tối ưu).
   * Viết Ansible Playbook thực hiện hardening tự động: cấu hình `sshd_config`, tham số nhân mạng `sysctl` (chống IP spoofing, SYN flood), phân quyền file nhạy cảm (`/etc/shadow`, `/etc/ssh`), tắt các dịch vụ/gói không cần thiết.
   * Chạy lại `Lynis` / `OpenSCAP` để đối chiếu chỉ số cải thiện và giải thích các cảnh báo còn lại.
3. **Reverse Proxy & ModSecurity WAF:**
   * Dựng một ứng dụng web mẫu (ví dụ: OWASP Juice Shop hoặc DVWA) chạy trong Docker container.
   * Cấu hình `Nginx` làm reverse proxy tích hợp `ModSecurity v3` và bộ luật `OWASP CRS`.
   * Thực hiện gửi các request kiểm thử (SQL Injection, XSS, Path Traversal) để xác nhận WAF chặn ở trạng thái `DetectionOnly` -> chuyển sang `On` (`403 Forbidden`) và đọc hiểu file `modsec_audit.log`.
4. **Quét lỗ hổng với Trivy:**
   * Quét container image và filesystem của server bằng `Trivy`, xuất kết quả dưới định dạng `JSON` và `Table`.

### Phần B: Phạm vi mở rộng (Thực hiện sau 20/12/2026 hoặc khi hoàn thành sớm Phần A)
1. **WAF False Positive Tuning:** Tạo một request hợp lệ bị OWASP CRS chặn nhầm, phân tích Rule ID trong audit log và viết rule ngoại lệ (`SecRuleRemoveById`) đúng chuẩn mà không làm giảm mức độ an toàn chung.
2. **Python Vulnerability Triage Script:** Viết script Python đọc file báo cáo `trivy-report.json`, lọc các CVE mức `CRITICAL`/`HIGH` đã có bản vá (`FixedVersion`), tổng hợp thành báo cáo Markdown/CSV phục vụ remediation tracking.
3. **TLS Termination:** Cấu hình chứng chỉ SSL/TLS (Self-signed hoặc mkcert) trên Nginx với các cipher suite an toàn (TLS 1.2/1.3).

---

## 4. Lộ trình thực hiện chi tiết (9-Day Action Plan)

| Giai đoạn | Thời gian | Hạng mục công việc cụ thể | Sản phẩm đầu ra (Deliverables) |
| :--- | :--- | :--- | :--- |
| **Phase 1: Infra & Access Control** | **12/12 – 13/12** (Ngày 1–2) | • Cài đặt 02 VM Ubuntu 24.04 LTS trên VMware.<br>• Cấu hình mạng nội bộ, tạo cặp khóa SSH Ed25519.<br>• Thiết lập Bastion Host (`ProxyJump`), khóa SSH trực tiếp vào VM2, cấu hình `ufw` và `Fail2Ban`. | • Kết nối SSH tới VM2 chỉ thành công khi đi qua VM1.<br>• File cấu hình `sshd_config` và script/lệnh thiết lập firewall. |
| **Phase 2: OS Hardening & Audit** | **14/12 – 16/12** (Ngày 3–5) | • Cài đặt Ansible trên Bastion/Control node.<br>• Chạy `lynis audit system` trên VM2 lấy báo cáo baseline.<br>• Viết Ansible Playbook (`hardening.yml`) áp dụng cấu hình SSH, `sysctl`, file permissions.<br>• Chạy lại audit và đối chiếu kết quả. | • Thư mục `ansible/` chứa `inventory.ini` và `hardening.yml`.<br>• Báo cáo so sánh `lynis-before.txt` và `lynis-after.txt`. |
| **Phase 3: WAF & Container Defense** | **17/12 – 19/12** (Ngày 6–8) | • Cài Docker trên VM2, chạy container web app ở mạng nội bộ.<br>• Cài đặt Nginx + ModSecurity v3 + OWASP CRS.<br>• Kiểm thử payload tấn công (SQLi/XSS), kiểm tra log chặn.<br>• Chạy `trivy image` và `trivy fs` xuất báo cáo lỗ hổng. | • File cấu hình `nginx.conf`, `modsecurity.conf`.<br>• Mẫu log `modsec_audit.log` ghi nhận request bị chặn.<br>• File `trivy-report.json`. |
| **Phase 4: Documentation & Review** | **20/12** (Ngày 9) | • Tổng hợp toàn bộ file cấu hình, script và sơ đồ kiến trúc.<br>• Viết `README.md` trình bày rõ phần đã hoàn thành và hướng mở rộng.<br>• Tự kiểm tra lại khả năng giải thích từng bước cấu hình để chuẩn bị cho Technical Assessment. | • Repository hoàn chỉnh trên GitHub sẵn sàng trình bày khi phỏng vấn. |

---

## 5. Cấu trúc Repository GitHub dự kiến

```text
hardened-web-waf-lab/
├── README.md                  # Tổng quan kiến trúc, hướng dẫn dựng lab & kết quả đạt được
├── plan.md                    # Kế hoạch và phạm vi triển khai dự án
├── diagrams/
│   └── architecture.png       # Sơ đồ phân vùng mạng & luồng xử lý request
├── ansible/
│   ├── inventory.ini          # Danh sách host (Bastion, Web-Edge)
│   └── hardening.yml          # Playbook tự động hóa hardening Ubuntu 24.04
├── nginx-waf/
│   ├── default.conf           # Cấu hình Nginx Reverse Proxy & Security Headers
│   └── modsecurity-custom.conf# Cấu hình bật WAF & rule ngoại lệ (nếu có)
├── docker/
│   └── docker-compose.yml     # Triển khai ứng dụng web mẫu cô lập mạng
├── scripts/
│   └── triage_trivy.py        # Script Python lọc CVE mức độ cao từ output của Trivy
└── reports/
    ├── lynis-baseline.txt     # Kết quả audit trước hardening
    ├── lynis-hardened.txt     # Kết quả audit sau hardening
    └── sample-waf-block.log   # Mẫu log ModSecurity phát hiện và chặn tấn công
```

---

## 6. Tiêu chí đánh giá hoàn thành (Definition of Done)

- [ ] Toàn bộ thao tác quản trị vào `web-edge-01` đều bắt buộc đi qua `bastion-01` bằng SSH Key; đăng nhập bằng password hoặc trực tiếp từ ngoài bị từ chối.
- [ ] Playbook Ansible chạy idempotent (chạy lại nhiều lần không lỗi) và cải thiện rõ rệt điểm số/cảnh báo kiểm toán trên `Lynis`.
- [ ] Container ứng dụng web không thể truy cập trực tiếp qua cổng ngoài mà bắt buộc đi qua `Nginx + ModSecurity WAF`.
- [ ] Gửi thử payload SQLi/XSS cơ bản qua `curl` hoặc trình duyệt nhận về mã lỗi `403 Forbidden` và ghi nhận đầy đủ chi tiết trong `modsec_audit.log`.
- [ ] Nắm vững cơ chế hoạt động và lý do của từng dòng cấu hình đã viết để tự tin trình bày trong vòng **Technical Assessment**.