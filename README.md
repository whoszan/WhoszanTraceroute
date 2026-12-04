# WhoszanTraceroute
"""
Traceroute с поддержкой ICMP, TCP и UDP.

Использование:
    traceroute [OPTIONS] IP_ADDRESS {tcp|udp|icmp}

Опции:
    -t  таймаут ожидания ответа (по умолчанию 2 с)
    -p  порт (для tcp или udp)
    -n  максимальное количество запросов (максимальный TTL)
    -v  вывод номера автономной системы для каждого IP (через whois)

Формат вывода:
    NUM IP TIME ms [AS]
    NUM *
"""