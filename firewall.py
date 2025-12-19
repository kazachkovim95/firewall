# -*- coding: utf-8 -*-
"""
Главный модуль firewall
Реализует простой firewall с управлением правилами через CLI,
логированием, обработкой исключений и поддержкой JSON-файлов.
"""

import json
import argparse
import logging
from typing import List, Dict


class FirewallError(Exception):
    """
    Базовое исключение firewall.

    Используется как родитель для всех пользовательских ошибок.
    """
    pass


class ValidationError(FirewallError):
    """
    Исключение для ошибок валидации входных данных.
    """
    pass


class Packet:
    """
    Класс, описывающий сетевой пакет.

    Attributes:
        src_ip (str): IP-адрес источника.
        dst_ip (str): IP-адрес назначения.
    """

    def __init__(self, src_ip: str, dst_ip: str):
        self.src_ip = src_ip
        self.dst_ip = dst_ip


class Rule:
    """
    Класс, описывающий правило firewall.

    Attributes:
        src_ip (str): IP-адрес источника или 'any'.
        dst_ip (str): IP-адрес назначения или 'any'.
        action (str): Действие правила ('allow' или 'deny').
    """

    def __init__(self, src_ip: str, dst_ip: str, action: str):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.action = action

    def matches(self, packet: Packet) -> bool:
        """
        Проверяет, подходит ли правило к переданному пакету.

        Args:
            packet (Packet): Сетевой пакет.

        Returns:
            bool: True, если правило применимо, иначе False.
        """
        src_match = self.src_ip == "any" or self.src_ip == packet.src_ip
        dst_match = self.dst_ip == "any" or self.dst_ip == packet.dst_ip
        return src_match and dst_match


def setup_logger() -> logging.Logger:
    """
    Настраивает и возвращает логгер firewall.

    Returns:
        logging.Logger: Настроенный логгер.
    """
    logger = logging.getLogger("firewall")
    logger.setLevel(logging.INFO)

    handler = logging.StreamHandler()
    formatter = logging.Formatter(
        "%(asctime)s - %(levelname)s - %(message)s"
    )
    handler.setFormatter(formatter)

    if not logger.handlers:
        logger.addHandler(handler)

    return logger


class Firewall:
    """
    Основной класс firewall.

    Хранит правила, применяет их к пакетам,
    ведёт статистику и логирование.
    """

    def __init__(self):
        self.rules: List[Rule] = []
        self.allowed_count = 0
        self.denied_count = 0
        self.logger = setup_logger()

    def _validate_ip(self, ip: str) -> None:
        """
        Проверяет корректность IP-адреса.

        Args:
            ip (str): IP-адрес или 'any'.

        Raises:
            ValidationError: Если IP-адрес некорректен.
        """
        if ip == "any":
            return

        parts = ip.split(".")
        if len(parts) != 4:
            raise ValidationError("Неверный формат IP-адреса")

        for part in parts:
            if not part.isdigit() or not 0 <= int(part) <= 255:
                raise ValidationError("Неверный IP-адрес")

    def rule_exists(self, src_ip: str, dst_ip: str, action: str) -> bool:
        """
        Проверяет, существует ли такое правило.

        Returns:
            bool: True, если правило уже есть.
        """
        return any(
            r.src_ip == src_ip
            and r.dst_ip == dst_ip
            and r.action == action
            for r in self.rules
        )

    def add_rule(self, src_ip: str, dst_ip: str, action: str) -> None:
        """
        Добавляет новое правило firewall.

        Args:
            src_ip (str): IP источника.
            dst_ip (str): IP назначения.
            action (str): 'allow' или 'deny'.

        Raises:
            ValidationError: При ошибке валидации.
        """
        self._validate_ip(src_ip)
        self._validate_ip(dst_ip)

        if action not in ("allow", "deny"):
            raise ValidationError("Недопустимое действие")

        if self.rule_exists(src_ip, dst_ip, action):
            raise ValidationError("Правило уже существует")

        self.rules.append(Rule(src_ip, dst_ip, action))

    def remove_rule(self, index: int) -> None:
        """
        Удаляет правило по индексу.

        Args:
            index (int): Индекс правила.

        Raises:
            ValidationError: Если индекс некорректен.
        """
        if index < 0 or index >= len(self.rules):
            raise ValidationError("Неверный индекс правила")

        del self.rules[index]

    def list_rules(self) -> List[Dict]:
        """
        Возвращает список правил в виде словарей.

        Returns:
            List[Dict]: Список правил.
        """
        return [
            {"src_ip": r.src_ip, "dst_ip": r.dst_ip, "action": r.action}
            for r in self.rules
        ]

    def apply_packet(self, packet: Packet) -> str:
        """
        Применяет правила firewall к пакету.

        Args:
            packet (Packet): Сетевой пакет.

        Returns:
            str: 'allow' или 'deny'.
        """
        self._validate_ip(packet.src_ip)
        self._validate_ip(packet.dst_ip)

        for rule in self.rules:
            if rule.matches(packet):
                if rule.action == "allow":
                    self.allowed_count += 1
                else:
                    self.denied_count += 1

                self.logger.info(
                    f"Пакет {rule.action}: "
                    f"{packet.src_ip} -> {packet.dst_ip}"
                )
                return rule.action

        self.denied_count += 1
        self.logger.info("Пакет запрещён (правило не найдено)")
        return "deny"

    def get_stats(self) -> Dict[str, int]:
        """
        Возвращает статистику firewall.

        Returns:
            Dict[str, int]: Статистика пакетов.
        """
        return {
            "allowed": self.allowed_count,
            "denied": self.denied_count
        }

    def load_rules(self, path: str) -> None:
        """
        Загружает правила из JSON-файла.

        Args:
            path (str): Путь к файлу.
        """
        with open(path, "r", encoding="utf-8") as file:
            data = json.load(file)

        self.rules.clear()
        for rule in data:
            self.add_rule(
                rule["src_ip"],
                rule["dst_ip"],
                rule["action"]
            )

    def save_rules(self, path: str) -> None:
        """
        Сохраняет правила в JSON-файл.

        Args:
            path (str): Путь к файлу.
        """
        with open(path, "w", encoding="utf-8") as file:
            json.dump(
                self.list_rules(),
                file,
                indent=4,
                ensure_ascii=False
            )


def parse_arguments():
    """
    Разбирает аргументы командной строки.

    Returns:
        argparse.Namespace: Аргументы пользователя.
    """
    parser = argparse.ArgumentParser(description="Simple Firewall")
    subparsers = parser.add_subparsers(dest="command")

    add = subparsers.add_parser("add-rule")
    add.add_argument("--src", required=True)
    add.add_argument("--dst", required=True)
    add.add_argument("--action", required=True)

    remove = subparsers.add_parser("remove-rule")
    remove.add_argument("--index", type=int, required=True)

    subparsers.add_parser("list-rules")

    check = subparsers.add_parser("check")
    check.add_argument("--src", required=True)
    check.add_argument("--dst", required=True)

    load_cmd = subparsers.add_parser("load-rules")
    load_cmd.add_argument("--file", required=True)

    save_cmd = subparsers.add_parser("save-rules")
    save_cmd.add_argument("--file", required=True)

    return parser.parse_args()


if __name__ == "__main__":
    firewall = Firewall()
    args = parse_arguments()

    try:
        if args.command == "add-rule":
            firewall.add_rule(args.src, args.dst, args.action)
            print("Правило добавлено")

        elif args.command == "remove-rule":
            firewall.remove_rule(args.index)
            print("Правило удалено")

        elif args.command == "list-rules":
            for i, rule in enumerate(firewall.list_rules()):
                print(i, rule)

        elif args.command == "check":
            packet = Packet(args.src, args.dst)
            result = firewall.apply_packet(packet)
            print("Результат:", result)

        elif args.command == "load-rules":
            firewall.load_rules(args.file)
            print("Правила загружены из файла")

        elif args.command == "save-rules":
            firewall.save_rules(args.file)
            print("Правила сохранены в файл")

        else:
            print("Команда не указана")

    except FirewallError as error:
        print("Ошибка:", error)
