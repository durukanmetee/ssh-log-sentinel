import re
import json
import argparse
from collections import defaultdict
from datetime import datetime

FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)

def analyze_log(file_path, threshold):
    ip_attempts = defaultdict(lambda: {"count": 0, "users": set()})
    
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                match = FAILED_PATTERN.search(line)
                if match:
                    ip = match.group("ip")
                    user = match.group("user")
                    ip_attempts[ip]["count"] += 1
                    ip_attempts[ip]["users"].add(user)
    except FileNotFoundError:
        print(f"[!] Hata: '{file_path}' dosyası bulunamadı.")
        return None

    suspicious = {}
    for ip, data in ip_attempts.items():
        if data["count"] >= threshold:
            suspicious[ip] = {
                "failed_attempts": data["count"],
                "targeted_users": list(data["users"]),
                "risk_level": "HIGH" if data["count"] >= threshold * 2 else "MEDIUM"
            }
    return suspicious

def main():
    parser = argparse.ArgumentParser(description="SSH Brute-Force Log Analiz Aracı")
    parser.add_argument("-f", "--file", required=True, help="Analiz edilecek log dosyası yolu")
    parser.add_argument("-t", "--threshold", type=int, default=5, help="Alarm eşik değeri (Varsayılan: 5)")
    parser.add_argument("-o", "--output", help="Sonuçları JSON olarak kaydet")
    args = parser.parse_args()

    print(f"[*] '{args.file}' analiz ediliyor (Eşik: {args.threshold})...\n")
    results = analyze_log(args.file, args.threshold)

    if results is None:
        return

    if not results:
        print("[+] Eşik değerini aşan şüpheli IP tespit edilmedi.")
    else:
        print(f"[!] {len(results)} şüpheli IP tespit edildi:\n")
        for ip, info in sorted(results.items(), key=lambda x: x[1]["failed_attempts"], reverse=True):
            users_str = ", ".join(info["targeted_users"])
            print(f"  - IP: {ip:<15} | Deneme: {info['failed_attempts']:<4} | Risk: {info['risk_level']:<6} | Hedef Kullanıcılar: {users_str}")

    if args.output and results:
        report = {
            "scan_time": datetime.now().isoformat(),
            "analyzed_file": args.file,
            "threshold": args.threshold,
            "suspicious_ips": results
        }
        with open(args.output, "w", encoding="utf-8") as out:
            json.dump(report, out, indent=4, ensure_ascii=False)
        print(f"\n[+] Rapor '{args.output}' dosyasına kaydedildi.")

if __name__ == "__main__":
    main()
