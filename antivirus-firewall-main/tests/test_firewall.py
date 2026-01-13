"""
Tests unitaires pour le module firewall
Teste toutes les fonctionnalités du monitoring réseau

Ces tests vérifient:
- Chargement de la blocklist
- Validation des adresses IP
- Blocage des connexions
- Ajout/suppression d'IPs
- Monitoring en mode simulation
- Génération de statistiques
"""

import os
import tempfile
import shutil
import pytest
import json
import threading
import time
from unittest.mock import patch, MagicMock
from datetime import datetime

# Import des modules à tester
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.firewall import FirewallMonitor, BlockList, NetworkConnection
from src.utils import is_valid_ip, is_private_ip


class TestBlockList:
    """Tests pour la classe BlockList."""
    
    def setup_method(self):
        """Setup avant chaque test."""
        self.temp_dir = tempfile.mkdtemp()
        self.blocklist_file = os.path.join(self.temp_dir, 'test_blocklist.json')
        
        # Créer un fichier de blocklist de test
        test_blocklist = {
            "blocked_ips": [
                "192.168.1.100",
                "10.0.0.99",
                "172.16.1.50"
            ],
            "blocked_networks": [
                "192.168.100.0/24"
            ],
            "metadata": {
                "192.168.1.100": {
                    "reason": "Test IP",
                    "added_date": "2024-12-04T10:00:00",
                    "added_by": "test",
                    "threat_level": "medium"
                }
            }
        }
        
        with open(self.blocklist_file, 'w', encoding='utf-8') as f:
            json.dump(test_blocklist, f, indent=2)
    
    def teardown_method(self):
        """Cleanup après chaque test."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_load_blocklist_success(self):
        """Test le chargement réussi de la blocklist."""
        blocklist = BlockList(self.blocklist_file)
        
        # Vérifier le chargement
        stats = blocklist.get_stats()
        assert stats['total_blocked_ips'] == 3
        assert stats['total_blocked_networks'] == 1
        
        # Tester la détection
        is_blocked, reason = blocklist.is_blocked("192.168.1.100")
        assert is_blocked is True
        assert "Test IP" in reason
        
        is_blocked, reason = blocklist.is_blocked("8.8.8.8")
        assert is_blocked is False
        assert reason is None
    
    def test_load_blocklist_file_not_found(self):
        """Test quand le fichier blocklist n'existe pas."""
        nonexistent_file = os.path.join(self.temp_dir, 'nonexistent.json')
        blocklist = BlockList(nonexistent_file)
        
        # Devrait créer une blocklist par défaut
        stats = blocklist.get_stats()
        assert stats['total_blocked_ips'] >= 0  # Au moins vide
    
    def test_add_ip_success(self):
        """Test l'ajout réussi d'une IP."""
        blocklist = BlockList(self.blocklist_file)
        initial_count = blocklist.get_stats()['total_blocked_ips']
        
        success = blocklist.add_ip("203.0.113.1", "Test add IP", save_to_file=False)
        assert success is True
        
        # Vérifier l'ajout
        new_count = blocklist.get_stats()['total_blocked_ips']
        assert new_count == initial_count + 1
        
        is_blocked, reason = blocklist.is_blocked("203.0.113.1")
        assert is_blocked is True
        assert "Test add IP" in reason
    
    def test_add_invalid_ip(self):
        """Test l'ajout d'une IP invalide."""
        blocklist = BlockList(self.blocklist_file)
        
        # IP invalide
        success = blocklist.add_ip("invalid.ip", "Test", save_to_file=False)
        assert success is False
        
        # IP avec format incorrect
        success = blocklist.add_ip("256.256.256.256", "Test", save_to_file=False)
        assert success is False
    
    def test_remove_ip(self):
        """Test la suppression d'une IP."""
        blocklist = BlockList(self.blocklist_file)
        
        # Vérifier que l'IP est initialement bloquée
        is_blocked, _ = blocklist.is_blocked("192.168.1.100")
        assert is_blocked is True
        
        # Retirer l'IP
        success = blocklist.remove_ip("192.168.1.100", save_to_file=False)
        assert success is True
        
        # Vérifier que l'IP n'est plus bloquée
        is_blocked, _ = blocklist.is_blocked("192.168.1.100")
        assert is_blocked is False
    
    def test_network_blocking(self):
        """Test le blocage par plage réseau (CIDR)."""
        blocklist = BlockList(self.blocklist_file)
        
        # Tester des IPs dans la plage 192.168.100.0/24
        test_ips = [
            ("192.168.100.1", True),   # Dans la plage
            ("192.168.100.50", True),  # Dans la plage
            ("192.168.100.255", True), # Dans la plage
            ("192.168.101.1", False),  # Hors de la plage
            ("192.168.99.1", False),   # Hors de la plage
        ]
        
        for ip, should_be_blocked in test_ips:
            is_blocked, _ = blocklist.is_blocked(ip)
            assert is_blocked == should_be_blocked, f"IP {ip} should be {'blocked' if should_be_blocked else 'allowed'}"


class TestNetworkConnection:
    """Tests pour la classe NetworkConnection."""
    
    def test_network_connection_creation(self):
        """Test la création d'un objet NetworkConnection."""
        now = datetime.now()
        connection = NetworkConnection(
            timestamp=now,
            source_ip="192.168.1.10",
            destination_ip="8.8.8.8",
            source_port=12345,
            destination_port=443,
            protocol="TCP",
            direction="outbound",
            packet_size=1024
        )
        
        assert connection.source_ip == "192.168.1.10"
        assert connection.destination_ip == "8.8.8.8"
        assert connection.source_port == 12345
        assert connection.destination_port == 443
        assert connection.protocol == "TCP"
        assert connection.direction == "outbound"
        assert connection.packet_size == 1024
        assert connection.is_blocked is False
        assert connection.block_reason is None


class TestFirewallMonitor:
    """Tests pour la classe FirewallMonitor."""
    
    def setup_method(self):
        """Setup avant chaque test."""
        self.temp_dir = tempfile.mkdtemp()
        self.blocklist_file = os.path.join(self.temp_dir, 'test_blocklist.json')
        
        # Configuration de test
        self.config = {
            'firewall': {
                'blocklist_file': self.blocklist_file,
                'monitor_interface': '0.0.0.0',
                'enable_raw_socket': False,  # Mode simulation
                'log_all_connections': True
            },
            'logging': {
                'level': 'INFO'
            }
        }
        
        # Créer une blocklist de test
        test_blocklist = {
            "blocked_ips": ["192.168.1.100"],
            "blocked_networks": [],
            "metadata": {}
        }
        
        with open(self.blocklist_file, 'w', encoding='utf-8') as f:
            json.dump(test_blocklist, f)
    
    def teardown_method(self):
        """Cleanup après chaque test."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_firewall_initialization(self):
        """Test l'initialisation du firewall."""
        monitor = FirewallMonitor(self.config)
        
        assert monitor.blocklist_file == self.blocklist_file
        assert monitor.enable_raw_socket is False
        assert monitor.is_monitoring is False
        
        stats = monitor.get_statistics()
        assert stats['monitoring_status'] == 'stopped'
    
    def test_add_remove_ip_to_blocklist(self):
        """Test l'ajout/suppression d'IP via le monitor."""
        monitor = FirewallMonitor(self.config)
        
        # Ajouter une IP
        success = monitor.add_ip_to_blocklist("203.0.113.1", "Test IP")
        assert success is True
        
        # Vérifier que l'IP est bloquée
        is_blocked, _ = monitor.blocklist.is_blocked("203.0.113.1")
        assert is_blocked is True
        
        # Retirer l'IP
        success = monitor.remove_ip_from_blocklist("203.0.113.1")
        assert success is True
        
        # Vérifier que l'IP n'est plus bloquée
        is_blocked, _ = monitor.blocklist.is_blocked("203.0.113.1")
        assert is_blocked is False
    
    def test_monitoring_simulation_mode(self):
        """Test le monitoring en mode simulation."""
        monitor = FirewallMonitor(self.config)
        
        # Collecter les connexions détectées
        detected_connections = []
        
        def connection_callback(connection):
            detected_connections.append(connection)
        
        monitor.set_event_callback(connection_callback)
        
        # Démarrer le monitoring
        success = monitor.start_monitoring()
        assert success is True
        assert monitor.is_monitoring is True
        
        # Laisser tourner quelques secondes
        time.sleep(3)
        
        # Arrêter le monitoring
        monitor.stop_monitoring()
        assert monitor.is_monitoring is False
        
        # Vérifier qu'on a détecté des connexions
        assert len(detected_connections) > 0
        
        # Vérifier les statistiques
        stats = monitor.get_statistics()
        assert stats['connections_monitored'] > 0
        assert stats['monitoring_status'] == 'stopped'
    
    def test_connection_processing_blocked(self):
        """Test le traitement d'une connexion bloquée."""
        monitor = FirewallMonitor(self.config)
        
        # Créer une connexion depuis une IP bloquée
        connection = NetworkConnection(
            timestamp=datetime.now(),
            source_ip="192.168.1.100",  # IP dans la blocklist
            destination_ip="192.168.1.1",
            source_port=12345,
            destination_port=80,
            protocol="TCP",
            direction="inbound",
            packet_size=512
        )
        
        # Traiter la connexion
        monitor._process_connection(connection)
        
        # Vérifier que la connexion est marquée comme bloquée
        assert connection.is_blocked is True
        assert connection.block_reason is not None
        
        # Vérifier les statistiques
        stats = monitor.get_statistics()
        assert stats['connections_blocked'] >= 1
    
    def test_connection_processing_allowed(self):
        """Test le traitement d'une connexion autorisée."""
        monitor = FirewallMonitor(self.config)
        
        # Créer une connexion depuis une IP autorisée
        connection = NetworkConnection(
            timestamp=datetime.now(),
            source_ip="8.8.8.8",  # IP non bloquée
            destination_ip="192.168.1.1",
            source_port=53,
            destination_port=12345,
            protocol="UDP",
            direction="inbound",
            packet_size=64
        )
        
        # Traiter la connexion
        monitor._process_connection(connection)
        
        # Vérifier que la connexion est autorisée
        assert connection.is_blocked is False
        assert connection.block_reason is None
        
        # Vérifier les statistiques
        stats = monitor.get_statistics()
        assert stats['connections_allowed'] >= 1


class TestUtilsNetworking:
    """Tests pour les fonctions utilitaires réseau."""
    
    def test_is_valid_ip(self):
        """Test la validation d'adresses IP."""
        # IPs valides
        valid_ips = [
            "192.168.1.1",
            "8.8.8.8",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "255.255.255.255",
            "0.0.0.0"
        ]
        
        for ip in valid_ips:
            assert is_valid_ip(ip) is True, f"IP {ip} should be valid"
        
        # IPs invalides
        invalid_ips = [
            "256.1.1.1",
            "192.168.1",
            "192.168.1.1.1",
            "invalid.ip",
            "",
            "192.168.-1.1",
            "192.168.1.256"
        ]
        
        for ip in invalid_ips:
            assert is_valid_ip(ip) is False, f"IP {ip} should be invalid"
    
    def test_is_private_ip(self):
        """Test la détection d'IPs privées."""
        # IPs privées
        private_ips = [
            "192.168.1.1",
            "192.168.255.255",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255"
        ]
        
        for ip in private_ips:
            assert is_private_ip(ip) is True, f"IP {ip} should be private"
        
        # IPs publiques
        public_ips = [
            "8.8.8.8",
            "1.1.1.1",
            "203.0.113.1",
            "172.15.255.255",  # Juste avant la plage privée
            "172.32.0.1",      # Juste après la plage privée
            "9.255.255.255",   # Juste avant la plage 10.x
            "11.0.0.1"         # Juste après la plage 10.x
        ]
        
        for ip in public_ips:
            assert is_private_ip(ip) is False, f"IP {ip} should be public"


@pytest.mark.integration
class TestFirewallIntegration:
    """Tests d'intégration pour le firewall."""
    
    def setup_method(self):
        """Setup avant chaque test."""
        self.temp_dir = tempfile.mkdtemp()
        self.setup_test_environment()
    
    def teardown_method(self):
        """Cleanup après chaque test."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def setup_test_environment(self):
        """Crée un environnement de test complet."""
        self.blocklist_file = os.path.join(self.temp_dir, 'blocklist.json')
        
        # Créer une blocklist avec différents types d'entrées
        blocklist_data = {
            "blocked_ips": [
                "192.168.1.100",
                "10.0.0.99",
                "203.0.113.100"
            ],
            "blocked_networks": [
                "192.168.100.0/24",
                "10.10.10.0/24"
            ],
            "metadata": {
                "192.168.1.100": {
                    "reason": "Scan de ports détecté",
                    "added_date": "2024-12-04T10:00:00",
                    "threat_level": "high"
                }
            }
        }
        
        with open(self.blocklist_file, 'w', encoding='utf-8') as f:
            json.dump(blocklist_data, f, indent=2)
        
        self.config = {
            'firewall': {
                'blocklist_file': self.blocklist_file,
                'enable_raw_socket': False,
                'log_all_connections': True
            },
            'logging': {'level': 'INFO'}
        }
    
    def test_complete_firewall_workflow(self):
        """Test complet: chargement, monitoring, blocage."""
        monitor = FirewallMonitor(self.config)
        
        # Vérifier le chargement de la blocklist
        stats = monitor.get_statistics()
        blocklist_stats = stats['blocklist_stats']
        assert blocklist_stats['total_blocked_ips'] == 3
        assert blocklist_stats['total_blocked_networks'] == 2
        
        # Tester le blocage d'IPs individuelles
        test_cases = [
            ("192.168.1.100", True),    # IP directe
            ("192.168.100.50", True),   # Dans réseau bloqué
            ("10.10.10.1", True),       # Dans réseau bloqué
            ("8.8.8.8", False),         # IP publique autorisée
            ("192.168.1.50", False),    # IP privée non bloquée
        ]
        
        for ip, should_be_blocked in test_cases:
            is_blocked, _ = monitor.blocklist.is_blocked(ip)
            assert is_blocked == should_be_blocked, \
                f"IP {ip} should be {'blocked' if should_be_blocked else 'allowed'}"
        
        # Tester l'ajout dynamique d'IPs
        new_ip = "198.51.100.1"
        success = monitor.add_ip_to_blocklist(new_ip, "Test ajout dynamique")
        assert success is True
        
        is_blocked, reason = monitor.blocklist.is_blocked(new_ip)
        assert is_blocked is True
        assert "Test ajout dynamique" in reason
    
    def test_monitoring_with_callbacks(self):
        """Test du monitoring avec callbacks en temps réel."""
        monitor = FirewallMonitor(self.config)
        
        # Collecter tous les événements
        events = []
        blocked_events = []
        allowed_events = []
        
        def event_callback(connection):
            events.append(connection)
            if connection.is_blocked:
                blocked_events.append(connection)
            else:
                allowed_events.append(connection)
        
        monitor.set_event_callback(event_callback)
        
        # Démarrer le monitoring pour une courte période
        monitor.start_monitoring()
        time.sleep(2)  # Laisser quelques connexions se produire
        monitor.stop_monitoring()
        
        # Vérifier qu'on a capturé des événements
        assert len(events) > 0, "Should have captured some network events"
        
        # Vérifier qu'on a des connexions bloquées (IP 192.168.1.100 dans simulation)
        assert len(blocked_events) > 0, "Should have blocked some connections"
        
        # Vérifier les statistiques finales
        final_stats = monitor.get_statistics()
        assert final_stats['connections_monitored'] == len(events)
        assert final_stats['connections_blocked'] == len(blocked_events)
        assert final_stats['connections_allowed'] == len(allowed_events)


if __name__ == '__main__':
    # Lancer les tests si exécuté directement
    pytest.main([__file__, '-v'])