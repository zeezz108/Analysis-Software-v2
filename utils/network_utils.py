"""
Модуль сетевых утилит

Содержит функции для:
- Расчёта адреса сети по IP и маске
- Проверки принадлежности IP к сети
- Преобразования масок (CIDR <-> десятичная)
- Работы с подсетями
"""

import ipaddress
from typing import Tuple, Optional


def cidr_to_decimal_mask(cidr: int) -> str:
    """
    Преобразует CIDR маску в десятичный формат.

    Args:
        cidr: CIDR маска (0-32)

    Returns:
        Десятичная маска в виде "255.255.255.0"

    Examples:
        >>> cidr_to_decimal_mask(24)
        '255.255.255.0'
        >>> cidr_to_decimal_mask(16)
        '255.255.0.0'
    """
    if not 0 <= cidr <= 32:
        return "0.0.0.0"

    mask_int = (0xFFFFFFFF << (32 - cidr)) & 0xFFFFFFFF
    return f"{(mask_int >> 24) & 0xFF}.{(mask_int >> 16) & 0xFF}.{(mask_int >> 8) & 0xFF}.{mask_int & 0xFF}"


def decimal_mask_to_cidr(mask: str) -> Optional[int]:
    """
    Преобразует десятичную маску в CIDR формат.

    Маска должна быть непрерывной (единицы слева, нули справа).
    Некорректная маска — «255.0.255.0», «255.255.255.256», «abc» —
    даёт None, а не /0: иначе опечатка в маске превращала правило
    экрана или маршрут в «любой адрес».

    Args:
        mask: Десятичная маска (например, "255.255.255.0")

    Returns:
        CIDR маска (0-32) или None, если маска некорректна

    Examples:
        >>> decimal_mask_to_cidr("255.255.255.0")
        24
        >>> decimal_mask_to_cidr("255.255.0.0")
        16
        >>> decimal_mask_to_cidr("255.0.255.0") is None
        True
    """
    from utils.validators import validate_ip, mask_to_prefix
    if not isinstance(mask, str):
        return None
    mask = mask.strip()
    if not validate_ip(mask):
        return None
    return mask_to_prefix(mask)


def mask_prefix(mask) -> Optional[int]:
    """Длина префикса для маски в любой записи: «24» или «255.255.255.0».

    Пробелы по краям допускаются (значения из старых файлов), всё прочее —
    строго: знак, нелатинские цифры, разрывы в маске дают None.
    """
    from utils.validators import mask_to_prefix
    if mask is None:
        return None
    return mask_to_prefix(str(mask).strip())


def parse_ipv4(ip) -> Optional[ipaddress.IPv4Address]:
    """Разбирает IPv4-адрес строго (см. validate_ip); пробелы по краям допускаются."""
    from utils.validators import validate_ip
    if ip is None:
        return None
    text = str(ip).strip()
    if not validate_ip(text):
        return None
    return ipaddress.IPv4Address(text)


def parse_ipv4_network(network_ip, mask=None) -> Optional[ipaddress.IPv4Network]:
    """Разбирает сеть: «192.168.1.0/24», «10.0.0.0/255.0.0.0» или пару (адрес, маска).

    Биты хоста обнуляются. Некорректная запись даёт None.
    """
    if network_ip is None:
        return None
    text = str(network_ip).strip()
    if mask is None:
        if text.count('/') != 1:
            return None
        text, mask = text.split('/')
    addr = parse_ipv4(text)
    prefix = mask_prefix(mask)
    if addr is None or prefix is None:
        return None
    return ipaddress.IPv4Network(f"{addr}/{prefix}", strict=False)


def calculate_network(ip: str, mask: str) -> str:
    """
    Рассчитывает адрес сети по IP и маске.

    Поддерживает маску как в CIDR формате (число), так и в десятичном формате.
    Для некорректного адреса или маски возвращает "0.0.0.0".

    Args:
        ip: IP-адрес (например, "192.168.1.100")
        mask: Маска ("24" или "255.255.255.0")

    Returns:
        Адрес сети (например, "192.168.1.0")

    Examples:
        >>> calculate_network("192.168.1.100", "24")
        '192.168.1.0'
        >>> calculate_network("10.0.0.50", "255.255.0.0")
        '10.0.0.0'
    """
    network = parse_ipv4_network(ip, mask) if ip and mask is not None and str(mask) != "" else None
    if network is None:
        return "0.0.0.0"
    return str(network.network_address)


def calculate_broadcast(ip: str, mask: str) -> str:
    """
    Рассчитывает широковещательный адрес для сети.

    Args:
        ip: IP-адрес
        mask: Маска ("24" или "255.255.255.0")

    Returns:
        Широковещательный адрес

    Examples:
        >>> calculate_broadcast("192.168.1.100", "24")
        '192.168.1.255'
    """
    network = parse_ipv4_network(ip, mask) if ip and mask else None
    if network is None:
        return "255.255.255.255"
    return str(network.broadcast_address)


def calculate_host_range(ip: str, mask: str) -> Tuple[str, str]:
    """
    Рассчитывает диапазон доступных хостов в сети.

    Для /31 (RFC 3021) оба адреса рабочие, для /32 — единственный адрес.

    Args:
        ip: IP-адрес
        mask: Маска

    Returns:
        Кортеж (первый_доступный_IP, последний_доступный_IP)

    Examples:
        >>> calculate_host_range("192.168.1.100", "24")
        ('192.168.1.1', '192.168.1.254')
    """
    network = parse_ipv4_network(ip, mask) if ip and mask else None
    if network is None:
        return ("0.0.0.0", "0.0.0.0")
    if network.prefixlen >= 31:
        return (str(network.network_address), str(network.broadcast_address))
    first = network.network_address + 1
    last = network.broadcast_address - 1
    return (str(first), str(last))


def is_ip_in_network(ip: str, network_ip: str, mask: str) -> bool:
    """
    Проверяет, принадлежит ли IP-адрес указанной сети.

    Некорректная маска («abc», «255.0.255.0») — не «любая сеть»,
    а отсутствие совпадения.

    Args:
        ip: Проверяемый IP-адрес
        network_ip: Адрес сети
        mask: Маска сети

    Returns:
        True если IP принадлежит сети, иначе False

    Examples:
        >>> is_ip_in_network("192.168.1.100", "192.168.1.0", "24")
        True
        >>> is_ip_in_network("192.168.2.100", "192.168.1.0", "24")
        False
    """
    if not all([ip, network_ip]) or mask is None or str(mask) == "":
        return False

    addr = parse_ipv4(ip)
    network = parse_ipv4_network(network_ip, mask)
    if addr is None or network is None:
        return False
    return addr in network


def get_network_size(mask: str) -> int:
    """
    Возвращает количество доступных хостов в сети.

    /31 — канал «точка-точка» (RFC 3021): оба адреса рабочие, хостов 2.
    /32 — один адрес.

    Args:
        mask: Маска ("24" или "255.255.255.0")

    Returns:
        Количество хостов (0 для некорректной маски)

    Examples:
        >>> get_network_size("24")
        254
        >>> get_network_size("30")
        2
        >>> get_network_size("31")
        2
        >>> get_network_size("32")
        1
    """
    cidr = mask_prefix(mask)
    if cidr is None:
        return 0
    if cidr == 32:
        return 1
    if cidr == 31:
        return 2
    return 2 ** (32 - cidr) - 2


def is_valid_network_pair(ip1: str, mask1: str, ip2: str, mask2: str) -> bool:
    """
    Проверяет, находятся ли два IP в одной сети.

    Args:
        ip1: Первый IP
        mask1: Маска первого IP
        ip2: Второй IP
        mask2: Маска второго IP

    Returns:
        True если оба IP в одной сети, иначе False
    """
    if not all([ip1, mask1, ip2, mask2]):
        return False

    network1 = calculate_network(ip1, mask1)
    network2 = calculate_network(ip2, mask2)

    return network1 == network2


def find_free_ip(ip, mask, used, keep_if_free: bool = False) -> Optional[str]:
    """Свободный адрес хоста в подсети ip/mask.

    Поиск идёт по кругу, начиная со следующего за ip адреса; адреса сети
    и широковещательный пропускаются (кроме /31 и /32).

    Args:
        ip: исходный адрес
        mask: маска ("24" или "255.255.255.0")
        used: множество занятых адресов (строки)
        keep_if_free: вернуть сам ip, если он свободен

    Returns:
        Свободный адрес или None, если подсеть заполнена или данные неверны.
    """
    network = parse_ipv4_network(ip, mask) if ip and mask else None
    addr = parse_ipv4(ip)
    if network is None or addr is None:
        return None
    taken = {str(u).strip() for u in used}
    if keep_if_free and str(addr) not in taken:
        return str(addr)
    if network.prefixlen >= 31:
        candidates = [network.network_address + i for i in range(network.num_addresses)]
    else:
        candidates = [network.network_address + i for i in range(1, network.num_addresses - 1)]
    if not candidates:
        return None
    try:
        start = candidates.index(addr) + 1
    except ValueError:
        start = 0
    for k in range(len(candidates)):
        cand = candidates[(start + k) % len(candidates)]
        if str(cand) not in taken and cand != addr:
            return str(cand)
    return None


def get_next_ip(ip: str, increment: int = 1) -> Optional[str]:
    """
    Возвращает следующий IP-адрес.

    Args:
        ip: Исходный IP-адрес
        increment: Шаг увеличения

    Returns:
        Следующий IP или None при ошибке

    Examples:
        >>> get_next_ip("192.168.1.1")
        '192.168.1.2'
        >>> get_next_ip("192.168.1.254")
        '192.168.1.255'
    """
    try:
        ip_obj = ipaddress.IPv4Address(ip)
        next_ip = ip_obj + increment
        return str(next_ip)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError):
        return None


def get_previous_ip(ip: str, decrement: int = 1) -> Optional[str]:
    """
    Возвращает предыдущий IP-адрес.

    Args:
        ip: Исходный IP-адрес
        decrement: Шаг уменьшения

    Returns:
        Предыдущий IP или None при ошибке
    """
    try:
        ip_obj = ipaddress.IPv4Address(ip)
        prev_ip = ip_obj - decrement
        return str(prev_ip)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError):
        return None


def ip_to_int(ip: str) -> Optional[int]:
    """
    Преобразует IP-адрес в целое число.

    Args:
        ip: IP-адрес в виде строки

    Returns:
        Целое число или None при ошибке

    Examples:
        >>> ip_to_int("192.168.1.1")
        3232235521
    """
    try:
        return int(ipaddress.IPv4Address(ip))
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError):
        return None


def int_to_ip(ip_int: int) -> Optional[str]:
    """
    Преобразует целое число в IP-адрес.

    Args:
        ip_int: Целое число (0 - 4294967295)

    Returns:
        IP-адрес или None при ошибке

    Examples:
        >>> int_to_ip(3232235521)
        '192.168.1.1'
    """
    try:
        return str(ipaddress.IPv4Address(ip_int))
    except (ValueError, ipaddress.AddressValueError):
        return None


def sort_ips(ips: list) -> list:
    """
    Сортирует список IP-адресов.

    Args:
        ips: Список IP-адресов в виде строк

    Returns:
        Отсортированный список IP-адресов
    """
    valid_ips = []
    for ip in ips:
        ip_int = ip_to_int(ip)
        if ip_int is not None:
            valid_ips.append((ip_int, ip))

    valid_ips.sort(key=lambda x: x[0])
    return [ip for _, ip in valid_ips]


# Константы для распространённых сетей
COMMON_NETWORKS = {
    "192.168.0.0/16": "Частная сеть (C класс)",
    "10.0.0.0/8": "Частная сеть (A класс)",
    "172.16.0.0/12": "Частная сеть (B класс)",
    "169.254.0.0/16": "Link-local (APIPA)",
    "127.0.0.0/8": "Локальный хост (loopback)",
    "0.0.0.0/0": "Маршрут по умолчанию",
    "224.0.0.0/4": "Мультикаст",
    "240.0.0.0/4": "Резервирование"
}


def get_network_description(network_cidr: str) -> str:
    """
    Возвращает описание для распространённых сетей.

    Args:
        network_cidr: Сеть в формате CIDR (например, "192.168.0.0/16")

    Returns:
        Описание сети или "Неизвестная сеть"
    """
    return COMMON_NETWORKS.get(network_cidr, "Неизвестная сеть")