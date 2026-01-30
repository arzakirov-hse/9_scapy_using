from scapy.all import sniff
from scapy.layers.http import HTTPRequest, HTTPResponse


def process_packet(packet):
    """Обработка HTTP пакетов"""
    if packet.haslayer(HTTPRequest):
        http_layer = packet[HTTPRequest]
        print(f"[HTTP REQUEST] {http_layer.Method} {http_layer.Host}{http_layer.Path}")

        # Извлечение заголовков
        if http_layer.Authorization:
            print(f"Обнаружена авторизация: {http_layer.Authorization[:50]}...")

        # Дополнительная информация
        if http_layer.User_Agent:
            print(f"User-Agent: {http_layer.User_Agent[:80]}")

    if packet.haslayer(HTTPResponse):
        http_layer = packet[HTTPResponse]
        print(f"[HTTP RESPONSE] Status: {http_layer.Status_Code}")

        # Размер ответа
        if hasattr(http_layer, 'Content_Length'):
            print(f"Content-Length: {http_layer.Content_Length}")

try:
    packets = sniff(filter="tcp port 80", prn=process_packet, timeout=20)

    print(f"Перехвачено пакетов: {len(packets)}")

    http_requests = [p for p in packets if p.haslayer(HTTPRequest)]
    http_responses = [p for p in packets if p.haslayer(HTTPResponse)]

    print(f"HTTP запросов: {len(http_requests)}")
    print(f"HTTP ответов: {len(http_responses)}")

    if len(packets) == 0:
        print("Трафик не обнаружен.")

except KeyboardInterrupt:
    print("Перехват прерван пользователем")
except Exception as e:
    print(f"Ошибка: {e}")