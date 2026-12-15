#  SSH Log Sentinel

Linux sunucularındaki `auth.log` kayıtlarını analiz ederek olası **SSH Brute-Force** saldırılarını tespit eden, saldırgan IP adreslerini ve hedef alınan kullanıcı hesaplarını raporlayan hafif bir SOC/Blue Team aracı.

## Özellikler
- Başarısız parola denemelerini Regex tabanlı yüksek hızda ayrıştırma
- Özelleştirilebilir alarm eşik değeri (`--threshold`)
- IP bazlı risk derecelendirmesi (`MEDIUM` / `HIGH`)
- SIEM veya otomasyon araçlarına entegrasyon için JSON çıktı desteği

## Kurulum ve Kullanım

Harici kütüphane gerektirmez (Standart Python 3 kütüphaneleri ile çalışır).

```bash
git clone [https://github.com/durukanmetee/ssh-log-sentinel.git](https://github.com/durukanmetee/ssh-log-sentinel.git)
cd ssh-log-sentinel
python3 sentinel.py -f sample_auth.log -t 3 -o rapor.json
