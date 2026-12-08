import sys, time, random, socket, ssl, threading, csv
from dataclasses import dataclass
from statistics import median
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.message
import dns.query
import dns.rdatatype
import dns.rcode
from PySide6.QtCore import QObject, Signal, QThread
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QSpinBox, QProgressBar, QTableWidget, QTableWidgetItem,
    QFileDialog, QMessageBox, QHeaderView, QAbstractItemView)

APP_TITLE = "DNS Speed Tester"

@dataclass(frozen=True)
class Resolver:
    name: str
    primary: str
    secondary: str = ""
    category: str = "Обычный"

# DNS Jumper list supplied by the user. First address is primary; second is fallback.
RESOLVERS = [
    Resolver("Google Public DNS", "8.8.8.8", "8.8.4.4"),
    Resolver("OpenDNS", "208.67.222.222", "208.67.220.220"),
    Resolver("OpenDNS 2", "208.67.222.220", "208.67.220.222"),
    Resolver("Yandex", "77.88.8.1", "77.88.8.8"),
    Resolver("Cloudflare", "1.1.1.1", "1.0.0.1"),
    Resolver("Norton ConnectSafe Basic", "199.85.126.10", "199.85.127.10"),
    Resolver("Level 3 A", "209.244.0.3", "209.244.0.4"),
    Resolver("Level 3 B", "4.2.2.1", "4.2.2.2"),
    Resolver("Level 3 C", "4.2.2.3", "4.2.2.4"),
    Resolver("Level 3 D", "4.2.2.5", "4.2.2.6"),
    Resolver("Comodo Secure", "8.26.56.26", "8.20.247.20"),
    Resolver("Dyn", "216.146.35.35", "216.146.36.36"),
    Resolver("Norton DNS", "198.153.192.1", "198.153.194.1"),
    Resolver("Comodo", "156.154.70.22", "156.154.71.22"),
    Resolver("VeriSign Public DNS", "64.6.64.6", "64.6.65.6"),
    Resolver("Qwest", "205.171.3.65", "205.171.2.65"),
    Resolver("Safe DNS", "195.46.39.39", "195.46.39.40"),
    Resolver("UltraDNS", "204.69.234.1", "204.74.101.1"),
    Resolver("Zen Internet", "212.23.8.1", "212.23.3.1"),
    Resolver("Orange DNS", "195.92.195.94", "195.92.195.95"),
    Resolver("Hurricane Electric", "74.82.42.42"),
    Resolver("Neustar 1", "156.154.70.1", "156.154.71.1"),
    Resolver("Neustar 2", "156.154.70.5", "156.154.71.5"),
    Resolver("AdGuard", "94.140.14.14", "94.140.15.15"),
    Resolver("Quad9 Security", "9.9.9.9", "149.112.112.112"),
    Resolver("Quad9 No Security", "9.9.9.10", "149.112.112.10"),
    Resolver("NextDNS", "45.90.28.230", "45.90.30.230"),
    Resolver("DNS4EU", "86.54.11.100", "86.54.11.200"),
    Resolver("Sprint", "204.97.212.10", "204.117.214.10"),
    Resolver("DNS WATCH", "84.200.69.80", "84.200.70.40"),
    Resolver("Sprintlink", "199.2.252.10", "204.97.212.10"),
    Resolver("Freenom World", "80.80.80.80", "80.80.81.81"),
    Resolver("FDN", "80.67.169.12", "80.67.169.40"),
    Resolver("Censurfridns", "89.233.43.71", "91.239.100.100"),
    Resolver("OpenDNS Family", "208.67.222.123", "208.67.220.123", "Семейный фильтр"),
    Resolver("Norton ConnectSafe Family", "199.85.126.30", "199.85.127.30", "Семейный фильтр"),
    Resolver("Yandex Family", "77.88.8.7", "77.88.8.3", "Семейный фильтр"),
    Resolver("Cloudflare Malware + Adult Blocking", "1.1.1.3", "1.0.0.3", "Семейный фильтр"),
    Resolver("CleanBrowsing Family", "185.228.168.168", "185.228.169.168", "Семейный фильтр"),
    Resolver("CleanBrowsing Adult Filter", "185.228.168.10", "185.228.169.11", "Семейный фильтр"),
    Resolver("Neustar Family Secure", "156.154.70.3", "156.154.71.3", "Семейный фильтр"),
    Resolver("Neustar Business Secure", "156.154.70.4", "156.154.71.4", "Семейный фильтр"),
    Resolver("AdGuard Family", "94.140.14.15", "94.140.15.16", "Семейный фильтр"),
    Resolver("DNS4EU Family", "86.54.11.11", "86.54.11.211", "Семейный фильтр"),
    Resolver("Norton ConnectSafe Secure", "199.85.126.20", "199.85.127.20", "Защита"),
    Resolver("Yandex Safe", "77.88.8.88", "77.88.8.2", "Защита"),
    Resolver("Cloudflare Malware Blocking", "1.1.1.2", "1.0.0.2", "Защита"),
    Resolver("CleanBrowsing Secure", "185.228.168.9", "185.228.169.9", "Защита"),
    Resolver("Neustar Threat Protection", "156.154.70.2", "156.154.71.2", "Защита"),
    Resolver("DNS4EU Security", "86.54.11.13", "86.54.11.213", "Защита"),
]

DNS_TIMEOUT = 1.8
CONNECT_TIMEOUT = 3.0


def resolve_direct(host, resolver):
    """Query the selected public DNS IP directly; never use OS/system DNS."""
    last_error = "DNS недоступен"
    for server in (resolver.primary, resolver.secondary):
        if not server:
            continue
        try:
            q = dns.message.make_query(host, dns.rdatatype.A, use_edns=True)
            response = dns.query.udp(q, server, timeout=DNS_TIMEOUT, ignore_unexpected=True)
            if response.rcode() != dns.rcode.NOERROR:
                last_error = dns.rcode.to_text(response.rcode())
                continue
            ips = []
            for rrset in response.answer:
                if rrset.rdtype == dns.rdatatype.A:
                    ips.extend([r.address for r in rrset])
            if ips:
                return ips[0], server
            last_error = "Нет IPv4-записи (A)"
        except Exception as e:
            last_error = str(e).splitlines()[0][:90] or type(e).__name__
    raise RuntimeError(last_error)


def request_once(url, resolver):
    """Measure DNS + TCP + TLS + time to first HTTP response, following redirects."""
    started = time.perf_counter()
    dns_total = tcp_total = tls_total = 0.0
    current = url
    context = ssl.create_default_context()
    for hop in range(6):
        p = urlparse(current)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise RuntimeError("Поддерживаются адреса http:// и https://")
        host = p.hostname
        port = p.port or (443 if p.scheme == "https" else 80)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        t = time.perf_counter()
        ip, used_dns = resolve_direct(host, resolver)
        dns_total += time.perf_counter() - t
        t = time.perf_counter()
        raw = socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT)
        tcp_total += time.perf_counter() - t
        try:
            if p.scheme == "https":
                t = time.perf_counter()
                conn = context.wrap_socket(raw, server_hostname=host)
                tls_total += time.perf_counter() - t
            else:
                conn = raw
            conn.settimeout(CONNECT_TIMEOUT)
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: DNS-Speed-Tester/1.0\r\n"
                   "Accept: */*\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n")
            conn.sendall(req.encode("ascii", errors="ignore"))
            first = conn.recv(4096)
            if not first:
                raise RuntimeError("Сервер закрыл соединение без ответа")
            first_byte = time.perf_counter()
            header = first.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            status_line = header.splitlines()[0] if header else "HTTP response"
            status = int(status_line.split()[1]) if len(status_line.split()) > 1 else 0
            location = ""
            for line in header.splitlines()[1:]:
                if line.lower().startswith("location:"):
                    location = line.split(":", 1)[1].strip()
                    break
            conn.close()
            if status in (301, 302, 303, 307, 308) and location:
                current = urljoin(current, location)
                continue
            elapsed = (first_byte - started) * 1000
            return {
                "dns": dns_total * 1000, "tcp": tcp_total * 1000,
                "tls": tls_total * 1000, "total": elapsed,
                "ip": ip, "dns_server": used_dns, "status": status,
            }
        finally:
            try: raw.close()
            except Exception: pass
    raise RuntimeError("Слишком много перенаправлений")


class Worker(QObject):
    progress = Signal(int, int, str)
    row = Signal(dict)
    finished = Signal()
    failed = Signal(str)

    def __init__(self, url, attempts):
        super().__init__(); self.url = url; self.attempts = attempts; self._stop = False

    def stop(self): self._stop = True

    def run(self):
        try:
            results = []
            jobs = [(r, n) for n in range(self.attempts) for r in RESOLVERS]
            random.shuffle(jobs)
            total = len(jobs)
            done = 0
            # A small worker pool shortens the test while limiting added network load.
            with ThreadPoolExecutor(max_workers=5) as pool:
                future_map = {pool.submit(request_once, self.url, r): (r, n) for r, n in jobs}
                for future in as_completed(future_map):
                    if self._stop:
                        for f in future_map: f.cancel()
                        break
                    resolver, attempt = future_map[future]
                    try:
                        data = future.result()
                        results.append((resolver, data))
                        self.row.emit({"resolver": resolver, "data": data, "ok": True})
                    except Exception as e:
                        self.row.emit({"resolver": resolver, "data": {"error": str(e)[:110]}, "ok": False})
                    done += 1
                    self.progress.emit(done, total, f"Проверено {done} из {total}: {resolver.name}")
            if self._stop:
                self.failed.emit("Тест остановлен.")
            else:
                self.finished.emit()
        except Exception as e:
            self.failed.emit(str(e))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle(APP_TITLE); self.resize(1120, 720)
        self.results = {}; self.thread = None; self.worker = None
        root = QWidget(); self.setCentralWidget(root); layout = QVBoxLayout(root)
        intro = QLabel("Проверка DNS по фактическому ответу сайта\nЗапросы отправляются напрямую выбранным DNS-серверам. Настройки Windows и MikroTik программа не меняет.")
        intro.setWordWrap(True); layout.addWidget(intro)
        line = QHBoxLayout(); layout.addLayout(line)
        line.addWidget(QLabel("Адрес сайта:"))
        self.url = QLineEdit("https://mail.yandex.ru/"); self.url.setPlaceholderText("https://example.com"); line.addWidget(self.url, 1)
        line.addWidget(QLabel("Повторов:"))
        self.attempts = QSpinBox(); self.attempts.setRange(1, 10); self.attempts.setValue(3); line.addWidget(self.attempts)
        self.start_btn = QPushButton("Начать тест"); self.start_btn.clicked.connect(self.start_test); line.addWidget(self.start_btn)
        self.stop_btn = QPushButton("Остановить"); self.stop_btn.setEnabled(False); self.stop_btn.clicked.connect(self.stop_test); line.addWidget(self.stop_btn)
        self.progress = QProgressBar(); self.progress.setValue(0); layout.addWidget(self.progress)
        self.status = QLabel("Готово к тестированию. Время измеряется до первого HTTP-ответа, включая DNS, TCP, TLS и перенаправления.")
        self.status.setWordWrap(True); layout.addWidget(self.status)
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(["DNS-сервис", "Категория", "Успешно", "Медиана, мс", "DNS, мс", "TCP, мс", "TLS, мс", "IP сайта / ошибка"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(7, QHeaderView.Stretch)
        for c in range(1, 7): self.table.horizontalHeader().setSectionResizeMode(c, QHeaderView.ResizeToContents)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers); self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        layout.addWidget(self.table, 1)
        bottom = QHBoxLayout(); layout.addLayout(bottom)
        self.save_btn = QPushButton("Сохранить CSV"); self.save_btn.clicked.connect(self.save_csv); self.save_btn.setEnabled(False); bottom.addWidget(self.save_btn)
        bottom.addStretch(1)
        note = QLabel("Важно: это сетевой тест, а не измерение полной отрисовки страницы браузером. Результат зависит от сайта, CDN и школьного канала. Проверяются IPv4-записи.")
        note.setWordWrap(True); layout.addWidget(note)

    def start_test(self):
        raw = self.url.text().strip()
        if not raw: QMessageBox.warning(self, "Нет адреса", "Введите адрес сайта."); return
        if "://" not in raw: raw = "https://" + raw
        p = urlparse(raw)
        if p.scheme not in ("http", "https") or not p.hostname:
            QMessageBox.warning(self, "Некорректный адрес", "Введите адрес вида https://example.com"); return
        self.url.setText(raw); self.results.clear(); self.table.setRowCount(0); self.progress.setValue(0)
        self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True); self.save_btn.setEnabled(False)
        self.status.setText(f"Тестирование {len(RESOLVERS)} DNS-сервисов, повторов: {self.attempts.value()}…")
        self.thread = QThread(); self.worker = Worker(raw, self.attempts.value()); self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run); self.worker.progress.connect(self.on_progress)
        self.worker.row.connect(self.on_row); self.worker.finished.connect(self.on_finished)
        self.worker.failed.connect(self.on_failed); self.worker.finished.connect(self.thread.quit)
        self.worker.failed.connect(self.thread.quit); self.thread.finished.connect(self.cleanup)
        self.thread.start()

    def stop_test(self):
        if self.worker: self.worker.stop()
        self.stop_btn.setEnabled(False); self.status.setText("Останавливаю тест после завершения текущих запросов…")

    def on_progress(self, done, total, message):
        self.progress.setMaximum(total); self.progress.setValue(done); self.status.setText(message)

    def on_row(self, item):
        r = item["resolver"]; d = item["data"]
        entry = self.results.setdefault(r.name, {"resolver": r, "ok": [], "errors": []})
        if item["ok"]: entry["ok"].append(d)
        else: entry["errors"].append(d.get("error", "Ошибка"))
        self.refresh_table()

    def refresh_table(self):
        ordered = sorted(self.results.values(), key=lambda x: (not bool(x["ok"]), median([v["total"] for v in x["ok"]]) if x["ok"] else float("inf")))
        self.table.setRowCount(len(ordered))
        for i, e in enumerate(ordered):
            ok = e["ok"]; r = e["resolver"]
            vals = [r.name, r.category, f"{len(ok)}/{self.attempts.value()}"]
            if ok:
                vals += [f"{median([x['total'] for x in ok]):.1f}", f"{median([x['dns'] for x in ok]):.1f}",
                         f"{median([x['tcp'] for x in ok]):.1f}", f"{median([x['tls'] for x in ok]):.1f}",
                         ", ".join(sorted(set(x["ip"] for x in ok))) + " (" + ", ".join(sorted(set(x["dns_server"] for x in ok))) + ")"]
            else:
                vals += ["—", "—", "—", "—", (e["errors"][-1] if e["errors"] else "Ожидание")]
            for j, value in enumerate(vals): self.table.setItem(i, j, QTableWidgetItem(str(value)))

    def on_finished(self):
        self.status.setText("Тест завершён. Лучшие результаты находятся вверху таблицы.")
        self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False); self.save_btn.setEnabled(bool(self.results))

    def on_failed(self, message):
        self.status.setText(message); self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False); self.save_btn.setEnabled(bool(self.results))

    def cleanup(self):
        self.worker = None; self.thread = None

    def save_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить результаты", "dns_test_results.csv", "CSV (*.csv)")
        if not path: return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f, delimiter=";")
                w.writerow(["DNS-сервис", "Категория", "Успешных попыток", "Медиана total, ms", "DNS, ms", "TCP, ms", "TLS, ms", "IP сайта", "DNS IP", "Ошибки"])
                ordered = sorted(self.results.values(), key=lambda x: median([v["total"] for v in x["ok"]]) if x["ok"] else float("inf"))
                for e in ordered:
                    ok=e["ok"]; r=e["resolver"]
                    if ok:
                        w.writerow([r.name,r.category,len(ok),round(median([x['total'] for x in ok]),1),round(median([x['dns'] for x in ok]),1),round(median([x['tcp'] for x in ok]),1),round(median([x['tls'] for x in ok]),1),", ".join(sorted(set(x['ip'] for x in ok))),", ".join(sorted(set(x['dns_server'] for x in ok)))," | ".join(e['errors'])])
                    else: w.writerow([r.name,r.category,0,"","","","","",""," | ".join(e['errors'])])
            QMessageBox.information(self, "Сохранено", f"Отчёт сохранён:\n{path}")
        except Exception as e: QMessageBox.critical(self, "Ошибка сохранения", str(e))


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    win = MainWindow(); win.show()
    sys.exit(app.exec())

if __name__ == "__main__": main()
