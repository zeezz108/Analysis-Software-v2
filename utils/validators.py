"""
Модуль валидации сетевых параметров

Содержит функции для проверки корректности:
- IP-адресов
- MAC-адресов
- Масок подсети
- VLAN ID с учётом режима порта
"""

import re
from typing import Tuple


def validate_ip(ip: str) -> bool:
    """
    Проверяет корректность IP-адреса (IPv4).

    Проверка строгая: ровно четыре октета из латинских цифр 0–9,
    без ведущих нулей («192.168.01.1» — ошибка: одни программы читают
    такую запись как восьмеричную, другие отвергают), без пробелов
    и перевода строки по краям, каждый октет не больше 255.

    Args:
        ip: IP-адрес в виде строки (например, "192.168.1.1")

    Returns:
        True если IP-адрес корректен, иначе False

    Examples:
        >>> validate_ip("192.168.1.1")
        True
        >>> validate_ip("256.1.1.1")
        False
        >>> validate_ip("192.168.01.1")
        False
        >>> validate_ip("")
        False
    """
    if not ip or not isinstance(ip, str):
        return False

    # fullmatch, а не match с «$»: «$» пропускает перевод строки в конце.
    # [0-9] вместо \d: \d в Python совпадает и с арабскими, и с другими цифрами Юникода
    if not _IPV4_RE.fullmatch(ip):
        return False

    for octet in ip.split('.'):
        if len(octet) > 1 and octet[0] == '0':
            return False  # ведущий ноль
        if int(octet) > 255:
            return False

    return True


# Шаблоны строгой проверки (только латинские цифры)
_IPV4_RE = re.compile(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}')
_MAC_COLON_DASH_RE = re.compile(r'[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}')
_MAC_DOT_RE = re.compile(r'[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}')
_DIGITS_RE = re.compile(r'[0-9]+')


def validate_mac(mac: str) -> bool:
    """
    Проверяет корректность MAC-адреса.

    Поддерживаемые форматы:
    - 00:11:22:33:44:55 (шесть групп, разделённых двоеточием)
    - 00-11-22-33-44-55 (шесть групп, разделённых дефисом)
    - 0011.2233.4455 (три группы, разделённых точкой)

    Args:
        mac: MAC-адрес в виде строки

    Returns:
        True если MAC-адрес корректен, иначе False

    Examples:
        >>> validate_mac("00:11:22:33:44:55")
        True
        >>> validate_mac("00-11-22-33-44-55")
        True
        >>> validate_mac("0011.2233.4455")
        True
        >>> validate_mac("invalid")
        False
    """
    if not mac or not isinstance(mac, str):
        return False

    # Разделитель во всех шести группах один и тот же: «00:11-22:33-44:55» — ошибка
    return bool(_MAC_COLON_DASH_RE.fullmatch(mac) or _MAC_DOT_RE.fullmatch(mac))


def validate_mask(mask: str) -> bool:
    """
    Проверяет корректность маски подсети (формат CIDR).

    Args:
        mask: Маска в формате CIDR (число от 0 до 32)

    Returns:
        True если маска корректна, иначе False

    Examples:
        >>> validate_mask("24")
        True
        >>> validate_mask("0")
        True
        >>> validate_mask("32")
        True
        >>> validate_mask("33")
        False
        >>> validate_mask("abc")
        False
    """
    if not mask or not isinstance(mask, str):
        return False

    # Только латинские цифры, без знака, пробелов и ведущих нулей:
    # int() принял бы и " 24", и "+24", и "-0", и «٢٤»
    if not _DIGITS_RE.fullmatch(mask):
        return False
    if len(mask) > 1 and mask[0] == '0':
        return False
    return 0 <= int(mask) <= 32


def mask_to_prefix(mask: str):
    """Переводит маску в длину префикса (0–32).

    Принимает CIDR («24») и десятичную запись («255.255.255.0»).
    Десятичная маска обязана быть непрерывной: «255.0.255.0» — ошибка.

    Returns:
        Длину префикса или None, если маска некорректна.
    """
    if not isinstance(mask, str):
        return None
    if validate_mask(mask):
        return int(mask)
    if validate_ip(mask):
        value = 0
        for octet in mask.split('.'):
            value = (value << 8) | int(octet)
        inverted = (~value) & 0xFFFFFFFF
        # Непрерывная маска: после единиц идут только нули → инверсия вида 0…01…1
        if inverted & (inverted + 1):
            return None
        return bin(value).count('1')
    return None


def validate_vlan_id(vlan_id: str, vlan_mode: str = "untagged") -> bool:
    """
    Проверяет корректность VLAN ID с учётом режима порта.

    Args:
        vlan_id: Строка с VLAN ID (например "100" или "10,20,30" или "100-200")
        vlan_mode: Режим порта - "untagged" (access) или "tagged" (trunk)

    Returns:
        True если VLAN ID корректен, False если ошибка

    Examples:
        >>> validate_vlan_id("100", "untagged")
        True
        >>> validate_vlan_id("100,200", "untagged")  # Несколько VLAN в untagged - запрещено
        False
        >>> validate_vlan_id("100,200", "tagged")
        True
        >>> validate_vlan_id("100-200", "tagged")
        True
        >>> validate_vlan_id("", "tagged")  # Пустое значение допустимо
        True
    """
    # Пустое значение допустимо (VLAN не настроен)
    if not vlan_id or vlan_id.strip() == "":
        return True

    vlan_id = vlan_id.strip()

    # Режим untagged (access) - разрешён ТОЛЬКО один VLAN ID
    if vlan_mode == "untagged":
        if ',' in vlan_id or '-' in vlan_id:
            return False  # Несколько VLAN или диапазон недопустимы
        try:
            vid = int(vlan_id)
            return 1 <= vid <= 65000
        except ValueError:
            return False

    # Режим tagged (trunk) - разрешены несколько VLAN, диапазоны и комбинации
    elif vlan_mode == "tagged":
        vlan_parts = [v.strip() for v in vlan_id.split(',')]

        for part in vlan_parts:
            if not part:
                continue

            # Проверяем, является ли это диапазоном (например, "100-200")
            if '-' in part:
                try:
                    range_parts = part.split('-')
                    if len(range_parts) != 2:
                        return False
                    start_vid = int(range_parts[0].strip())
                    end_vid = int(range_parts[1].strip())
                    if not (1 <= start_vid <= 65000 and 1 <= end_vid <= 65000):
                        return False
                    if start_vid > end_vid:
                        return False
                except ValueError:
                    return False
            else:
                # Одиночный VLAN ID
                try:
                    vid = int(part)
                    if not (1 <= vid <= 65000):
                        return False
                except ValueError:
                    return False

        return True

    # Неизвестный режим
    return False


def validate_port_number(port: str) -> bool:
    """
    Проверяет корректность номера порта (1-65535).

    Args:
        port: Номер порта в виде строки

    Returns:
        True если порт корректен, иначе False
    """
    if not port or not isinstance(port, str):
        return False

    port = port.strip()
    if not _DIGITS_RE.fullmatch(port):
        return False
    return 1 <= int(port) <= 65535


def validate_port_range(port_range: str) -> bool:
    """
    Проверяет корректность диапазона портов (например, "1000-2000").

    Args:
        port_range: Диапазон портов в формате "start-end"

    Returns:
        True если диапазон корректен, иначе False
    """
    if not port_range or '-' not in port_range:
        return False

    parts = port_range.split('-')
    if len(parts) != 2:
        return False
    start, end = parts[0].strip(), parts[1].strip()
    if not (validate_port_number(start) and validate_port_number(end)):
        return False
    return int(start) <= int(end)


def validate_ports_list(ports_str: str) -> bool:
    """
    Проверяет корректность списка портов (например, "80,443,8080").

    Args:
        ports_str: Список портов через запятую

    Returns:
        True если все порты корректны, иначе False
    """
    if not ports_str:
        return True  # Пустой список допустим

    parts = [p.strip() for p in ports_str.split(',')]

    for part in parts:
        # Проверяем, может быть это диапазон
        if '-' in part:
            if not validate_port_range(part):
                return False
        else:
            if not validate_port_number(part):
                return False

    return True


def validate_cidr_network(network: str) -> bool:
    """
    Проверяет корректность сети в формате CIDR (например, "192.168.1.0/24").

    Маска — число 0–32 или непрерывная десятичная маска
    ("192.168.1.0/255.255.255.0").

    Args:
        network: Сеть в формате IP/маска

    Returns:
        True если сеть корректна, иначе False
    """
    if not network or not isinstance(network, str) or network.count('/') != 1:
        return False

    ip_part, mask_part = network.split('/')
    return validate_ip(ip_part) and mask_to_prefix(mask_part) is not None


def validate_address_or_network(value: str, allow_any: bool = True) -> bool:
    """Проверяет адрес из правила экрана: any, IP-адрес или подсеть."""
    if not isinstance(value, str):
        return False
    if allow_any and value.lower() == "any":
        return True
    if '/' in value:
        return validate_cidr_network(value)
    return validate_ip(value)


# Словарь с сообщениями об ошибках для удобства использования в UI
ERROR_MESSAGES = {
    'ip_invalid': 'Неверный формат IP-адреса!\nФормат: 192.168.1.1',
    'mac_invalid': 'Неверный формат MAC-адреса!\nФормат: 00:11:22:33:44:55',
    'mask_invalid': 'Неверный формат маски подсети!\nФормат: число от 0 до 32',
    'vlan_untagged_invalid': 'Для режима "untagged" разрешён ТОЛЬКО ОДИН VLAN ID!\nПример: 100',
    'vlan_tagged_invalid': 'Для режима "tagged" доступны форматы:\n• Один VLAN: 100\n• Несколько VLAN: 10,20,30\n• Диапазон: 100-200\n• Комбинация: 10,20,100-200',
    'port_invalid': 'Неверный номер порта!\nДиапазон: 1-65535',
    'port_range_invalid': 'Неверный диапазон портов!\nФормат: 1000-2000',
    'cidr_invalid': 'Неверный формат сети!\nФормат: 192.168.1.0/24'
}


def get_error_message(error_key: str) -> str:
    """
    Возвращает сообщение об ошибке по ключу.

    Args:
        error_key: Ключ ошибки из ERROR_MESSAGES

    Returns:
        Текст сообщения об ошибке
    """
    return ERROR_MESSAGES.get(error_key, 'Неизвестная ошибка валидации')