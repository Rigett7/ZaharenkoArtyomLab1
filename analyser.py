import pyshark
import pandas as pd
import matplotlib.pyplot as plt
from datetime import datetime
import argparse
import sys
import os


def extract_artifacts(pcap_file):


    print(f"Анализ файла: {pcap_file}")

    processes = []
    dns_queries = []
    suspicious_ips = []
    suspicious_domains = []
    all_ips = set()
    dhcp_requests = []

    bad_domains = ['malware', 'exploit', 'c2', 'botnet', '.xyz', '.top']
    bad_ips = ['10.0.0.100', '192.168.1.666', '185.183.96']

    try:
        cap = pyshark.FileCapture(pcap_file)

        packet_count = 0
        for packet in cap:
            packet_count += 1

            try:
                time_str = datetime.fromtimestamp(float(packet.sniff_timestamp)).strftime('%Y-%m-%d %H:%M:%S')

                if hasattr(packet, 'dns') and hasattr(packet.dns, 'qry_name'):
                    domain = packet.dns.qry_name
                    dns_entry = {
                        'time': time_str,
                        'domain': domain,
                        'source': packet.ip.src if hasattr(packet, 'ip') else 'N/A',
                        'type': 'DNS'
                    }
                    dns_queries.append(dns_entry)

                    if any(bad in domain.lower() for bad in bad_domains):
                        suspicious_domains.append({
                            'domain': domain,
                            'time': time_str,
                            'source': packet.ip.src if hasattr(packet, 'ip') else 'N/A',
                            'reason': 'Suspicious domain pattern'
                        })

                if hasattr(packet, 'bootp'):
                    dhcp_info = {
                        'time': time_str,
                        'type': 'DHCP',
                        'client_mac': packet.bootp.hw_mac if hasattr(packet.bootp, 'hw_mac') else 'N/A',
                        'client_ip': packet.bootp.ip_your if hasattr(packet.bootp, 'ip_your') else 'N/A',
                        'server_ip': packet.bootp.ip_server if hasattr(packet.bootp, 'ip_server') else 'N/A'
                    }
                    dhcp_requests.append(dhcp_info)

                    processes.append({
                        'name': f"DHCP_Client_{dhcp_info['client_mac'][-6:]}",
                        'time': time_str,
                        'source_mac': dhcp_info['client_mac'],
                        'requested_ip': dhcp_info['client_ip'],
                        'type': 'DHCP'
                    })

                if hasattr(packet, 'ip'):
                    src_ip = packet.ip.src
                    dst_ip = packet.ip.dst
                    all_ips.add(src_ip)
                    all_ips.add(dst_ip)

                    for bad_ip in bad_ips:
                        if bad_ip in src_ip:
                            suspicious_ips.append({
                                'ip': src_ip,
                                'time': time_str,
                                'type': 'source',
                                'reason': f'Matches {bad_ip}'
                            })
                        if bad_ip in dst_ip:
                            suspicious_ips.append({
                                'ip': dst_ip,
                                'time': time_str,
                                'type': 'destination',
                                'reason': f'Matches {bad_ip}'
                            })

                if hasattr(packet, 'http'):
                    process_name = "HTTP_Client"
                    if hasattr(packet.http, 'host'):
                        process_name = f"HTTP_{packet.http.host[:20]}"
                    
                    processes.append({
                        'name': process_name,
                        'time': time_str,
                        'source_ip': packet.ip.src if hasattr(packet, 'ip') else 'N/A',
                        'destination': packet.http.request_uri if hasattr(packet.http, 'request_uri') else 'HTTP',
                        'type': 'HTTP'
                    })

                if hasattr(packet, 'tcp') or hasattr(packet, 'udp'):
                    proto = 'TCP' if hasattr(packet, 'tcp') else 'UDP'
                    src_port = packet.tcp.srcport if hasattr(packet, 'tcp') else packet.udp.srcport if hasattr(packet, 'udp') else 'N/A'
                    dst_port = packet.tcp.dstport if hasattr(packet, 'tcp') else packet.udp.dstport if hasattr(packet, 'udp') else 'N/A'

                    processes.append({
                        'name': f"{proto}_Connection",
                        'time': time_str,
                        'source': f"{packet.ip.src if hasattr(packet, 'ip') else 'N/A'}:{src_port}",
                        'destination': f"{packet.ip.dst if hasattr(packet, 'ip') else 'N/A'}:{dst_port}",
                        'type': proto
                    })

            except AttributeError:
                continue
            except Exception as e:
                continue

        cap.close()

        print(f"Всего обработано пакетов: {packet_count}")
        print(f"Найдено DHCP запросов: {len(dhcp_requests)}")
        print(f"Найдено DNS запросов: {len(dns_queries)}")
        print(f"Найдено процессов/соединений: {len(processes)}")

        return {
            'processes': processes,
            'dns_queries': dns_queries,
            'dhcp_requests': dhcp_requests,
            'suspicious_ips': suspicious_ips,
            'suspicious_domains': suspicious_domains,
            'ip_addresses': list(all_ips),
            'total': packet_count
        }

    except Exception as e:
        print(f"Ошибка при анализе: {str(e)}")
        return None

def visualize_results(results):

    if not results:
        print("Нет результатов для визуализации")
        return

    print("РЕЗУЛЬТАТЫ АНАЛИЗА")

    if results['processes']:
        df_proc = pd.DataFrame(results['processes'])
        df_proc.to_csv('processes.csv', index=False, encoding='utf-8')
        print(f"\nТаблица процессов сохранена: processes.csv ({len(df_proc)} записей)")

        if 'type' in df_proc.columns:
            type_counts = df_proc['type'].value_counts()
            print("\nТипы активности:")
            for typ, count in type_counts.items():
                print(f"  {typ}: {count}")

        print("\nПримеры активности:")
        for i, proc in enumerate(results['processes'][:5]):
            print(f"  {i+1}. {proc['time'][11:19]} | {proc['name']:20} | {proc.get('type', 'N/A')}")

    if results['dns_queries']:
        df_dns = pd.DataFrame(results['dns_queries'])
        df_dns.to_csv('dns_queries.csv', index=False, encoding='utf-8')
        print(f"\nDNS запросы сохранены: dns_queries.csv ({len(df_dns)} записей)")

        if len(df_dns) > 1:
            try:
                df_dns['datetime'] = pd.to_datetime(df_dns['time'])
                df_dns['minute'] = df_dns['datetime'].dt.strftime('%H:%M')

                dns_counts = df_dns['minute'].value_counts().sort_index()

                plt.figure(figsize=(10, 4))
                plt.plot(dns_counts.index, dns_counts.values, 'b-', marker='o', linewidth=2)
                plt.xlabel('Время (HH:MM)', fontsize=12)
                plt.ylabel('Количество DNS запросов', fontsize=12)
                plt.title('DNS запросы по времени', fontsize=14)
                plt.grid(True, alpha=0.3)
                plt.xticks(rotation=45)
                plt.tight_layout()
                plt.savefig('dns_timeline.png', dpi=150)
                print(f"График сохранен: dns_timeline.png")
                plt.show()
            except Exception as e:
                print(f"! Не удалось создать график DNS: {e}")
    else:
        print("\nDNS запросы не найдены")

    if results['dhcp_requests']:
        df_dhcp = pd.DataFrame(results['dhcp_requests'])
        df_dhcp.to_csv('dhcp_requests.csv', index=False, encoding='utf-8')
        print(f"\nDHCP запросы сохранены: dhcp_requests.csv ({len(df_dhcp)} записей)")

        print("\nDHCP статистика:")
        unique_clients = df_dhcp['client_mac'].nunique()
        print(f"  Уникальных клиентов: {unique_clients}")

        if 'client_ip' in df_dhcp.columns:
            assigned_ips = df_dhcp[df_dhcp['client_ip'] != '0.0.0.0']['client_ip'].unique()
            print(f"  Назначенных IP: {len(assigned_ips)}")

    if results['suspicious_ips']:
        df_sus_ip = pd.DataFrame(results['suspicious_ips'])
        df_sus_ip.to_csv('suspicious_ips.csv', index=False, encoding='utf-8')
        print(f"\nПодозрительные IP сохранены: suspicious_ips.csv")
        print("Найденные подозрительные IP:")
        for ip in results['suspicious_ips'][:10]:
            print(f"  • {ip['ip']:15} ({ip['type']}) - {ip['reason']}")
    else:
        print(f"\nПодозрительные IP не найдены")

    if results['suspicious_domains']:
        df_sus_dom = pd.DataFrame(results['suspicious_domains'])
        df_sus_dom.to_csv('suspicious_domains.csv', index=False, encoding='utf-8')
        print(f"\nПодозрительные домены сохранены: suspicious_domains.csv")
        print("Найденные подозрительные домены:")
        for dom in results['suspicious_domains'][:10]:
            print(f"  • {dom['domain']:30} - {dom.get('reason', 'Unknown')}")
    else:
        print(f"\nПодозрительные домены не найдены")

    if results['ip_addresses']:
        with open('ip_addresses.txt', 'w', encoding='utf-8') as f:
            for ip in sorted(results['ip_addresses']):
                f.write(f"{ip}\n")
        print(f"\nIP адреса сохранены: ip_addresses.txt ({len(results['ip_addresses'])} уникальных)")

    print("ИТОГОВАЯ СТАТИСТИКА")

    print(f"Всего пакетов: {results['total']}")
    print(f"Процессов/соединений: {len(results['processes'])}")
    print(f"DNS запросов: {len(results['dns_queries'])}")
    print(f"DHCP запросов: {len(results.get('dhcp_requests', []))}")
    print(f"Уникальных IP: {len(results['ip_addresses'])}")
    print(f"Подозрительных IP: {len(results['suspicious_ips'])}")
    print(f"Подозрительных доменов: {len(results['suspicious_domains'])}")

    with open('analysis_report.txt', 'w', encoding='utf-8') as f:
        f.write("ОТЧЕТ АНАЛИЗА СЕТЕВОГО ДАМПА\n")
        f.write(f"Время анализа: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Всего пакетов: {results['total']}\n")
        f.write(f"Найдено активностей: {len(results['processes'])}\n")
        f.write(f"Уникальных IP: {len(results['ip_addresses'])}\n\n")

        if results['suspicious_ips']:
            f.write("ПОДОЗРИТЕЛЬНЫЕ IP:\n")
            for ip in results['suspicious_ips']:
                f.write(f"  {ip['ip']} - {ip['reason']}\n")

        if results['suspicious_domains']:
            f.write("\nПОДОЗРИТЕЛЬНЫЕ ДОМЕНЫ:\n")
            for dom in results['suspicious_domains']:
                f.write(f"  {dom['domain']}\n")

    print(f"\nТекстовый отчет сохранен: analysis_report.txt")


def main():
    parser = argparse.ArgumentParser(description='Анализ сетевого дампа')
    parser.add_argument('pcap_file', help='Файл .pcapng')

    args = parser.parse_args()

    if not os.path.exists(args.pcap_file):
        print(f"Файл не найден: {args.pcap_file}")
        sys.exit(1)
    results = extract_artifacts(args.pcap_file)

    print("Визуализация результатов")
    visualize_results(results)

    print(f"\nАнализ завершен")

if __name__ == "__main__":
    main()
