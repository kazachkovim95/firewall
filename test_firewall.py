# -*- coding: utf-8 -*-

import json
import os
import pytest
from firewall import Firewall, Packet, ValidationError


# 1. Проверяем успешное добавление правила
def test_add_rule_success():
    fw = Firewall()
    fw.add_rule("192.168.1.1", "10.0.0.1", "allow")
    assert len(fw.rules) == 1


# 2. Проверяем ошибку при неверном IP
def test_add_rule_invalid_ip():
    fw = Firewall()
    with pytest.raises(ValidationError):
        fw.add_rule("999.1.1.1", "10.0.0.1", "allow")


# 3. Проверяем ошибку при неверном действии
def test_add_rule_invalid_action():
    fw = Firewall()
    with pytest.raises(ValidationError):
        fw.add_rule("192.168.1.1", "10.0.0.1", "block")


# 4. Проверяем успешное удаление правила
def test_remove_rule_success():
    fw = Firewall()
    fw.add_rule("any", "10.0.0.1", "deny")
    fw.remove_rule(0)
    assert len(fw.rules) == 0


# 5. Проверяем ошибку при удалении по неверному индексу
def test_remove_rule_invalid_index():
    fw = Firewall()
    with pytest.raises(ValidationError):
        fw.remove_rule(0)


# 6. Проверяем разрешение пакета (allow)
def test_apply_packet_allow():
    fw = Firewall()
    fw.add_rule("192.168.1.1", "10.0.0.1", "allow")
    packet = Packet("192.168.1.1", "10.0.0.1")
    result = fw.apply_packet(packet)
    assert result == "allow"


# 7. Проверяем запрет пакета (deny)
def test_apply_packet_deny():
    fw = Firewall()
    fw.add_rule("any", "10.0.0.1", "deny")
    packet = Packet("192.168.1.5", "10.0.0.1")
    result = fw.apply_packet(packet)
    assert result == "deny"


# 8. Проверяем статистику firewall
def test_get_stats():
    fw = Firewall()
    fw.add_rule("any", "10.0.0.1", "deny")
    fw.apply_packet(Packet("1.1.1.1", "10.0.0.1"))
    stats = fw.get_stats()
    assert stats["denied"] == 1


# 9. Проверяем сохранение правил в файл
def test_save_rules(tmp_path):
    fw = Firewall()
    fw.add_rule("any", "10.0.0.1", "deny")
    file_path = tmp_path / "rules.json"
    fw.save_rules(str(file_path))
    assert os.path.exists(file_path)


# 10. Проверяем загрузку правил из файла
def test_load_rules(tmp_path):
    rules = [
        {"src_ip": "any", "dst_ip": "10.0.0.1", "action": "deny"}
    ]
    file_path = tmp_path / "rules.json"
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(rules, f)

    fw = Firewall()
    fw.load_rules(str(file_path))
    assert len(fw.rules) == 1
