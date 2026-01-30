from scapy.all import sniff

# Перехват пакетов
packets = sniff(count=10)  # Перехватить 10 пакетов
packets.summary()  # Краткая информация

# Детальная информация о пакете
packet = packets[0]
packet.show()  # Полная структура пакета