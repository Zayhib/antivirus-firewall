import os
import tempfile
import pytest
import time
import threading
from unittest.mock import patch, MagicMock

import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.firewall import FirewallMonitor, NetworkConnection
from src.utils import is_valid_ip


class TestFirewallMonitor:
    """Tests complets du moniteur firewall"""

    @pytest.fixture
    def temp_dir(self):
        """Répertoire temporaire pour les fichiers de test"""
        temp_dir = tempfile.mkdtemp(prefix="firewall_test_")
        yield temp_dir

    @pytest.fixture
    def config(self, temp_dir):
        """Configuration de test pour le firewall"""
        blocklist_file = os.path.join(temp_dir, 'blocklist.json')
        
        # Créer fichier blocklist initial
        import json
        initial_blocklist = {
            "192.168.1.100": {"reason": "Test blocked IP", "added_at": "2024-01-01T12:00:00"},
            "10.0.0.50": {"reason": "Malicious activity", "added_at": "2024-01-01T13:00:00"}
        }
        
        with open(blocklist_file, 'w') as f:
            json.dump(initial_blocklist, f, indent=2)
        
        return {
            'firewall': {
                'blocklist_file': blocklist_file,
                'log_file': os.path.join(temp_dir, 'firewall.log'),
                'enable_raw_socket': False,  # Désactivé pour tests
                'monitor_interval': 0.1,
                'connection_timeout': 5
            },
            'logging': {
                'level': 'DEBUG'
            }
        }

    @pytest.fixture
    def firewall_monitor(self, config):
        """Instance du moniteur firewall pour les tests"""
        return FirewallMonitor(config)

    # ===== TESTS GESTION BLOCKLIST =====

    def test_load_initial_blocklist(self, firewall_monitor):
        """Test chargement de la blocklist initiale"""
        stats = firewall_monitor.get_statistics()
        
        # Vérifier que les IPs de test sont chargées
        assert stats['blocklist_stats']['total_entries'] == 2
        
        # Vérifier fonctions de vérification
        assert firewall_monitor.is_ip_blocked('192.168.1.100') == True
        assert firewall_monitor.is_ip_blocked('10.0.0.50') == True
        assert firewall_monitor.is_ip_blocked('8.8.8.8') == False
        
        print(f"✅ Blocklist initiale: {stats['blocklist_stats']['total_entries']} IPs chargées")

    def test_add_ip_to_blocklist(self, firewall_monitor):
        """Test ajout d'IP à la blocklist"""
        test_ip = "203.0.113.45"
        reason = "Test automatisé"
        
        # Ajouter IP
        success = firewall_monitor.add_ip_to_blocklist(test_ip, reason)
        assert success == True
        
        # Vérifier ajout
        assert firewall_monitor.is_ip_blocked(test_ip) == True
        
        # Vérifier stats mise à jour
        stats = firewall_monitor.get_statistics()
        assert stats['blocklist_stats']['total_entries'] == 3  # 2 initiales + 1 ajoutée
        
        print(f"✅ IP ajoutée: {test_ip}")

    def test_remove_ip_from_blocklist(self, firewall_monitor):
        """Test suppression d'IP de la blocklist"""
        test_ip = "192.168.1.100"  # IP présente initialement
        
        # Vérifier présence initiale
        assert firewall_monitor.is_ip_blocked(test_ip) == True
        
        # Supprimer IP
        success = firewall_monitor.remove_ip_from_blocklist(test_ip)
        assert success == True
        
        # Vérifier suppression
        assert firewall_monitor.is_ip_blocked(test_ip) == False
        
        # Vérifier stats mise à jour
        stats = firewall_monitor.get_statistics()
        assert stats['blocklist_stats']['total_entries'] == 1  # 2 initiales - 1 supprimée
        
        print(f"✅ IP supprimée: {test_ip}")

    def test_add_invalid_ip(self, firewall_monitor):
        """Test ajout d'IP invalide"""
        invalid_ips = [
            "999.999.999.999",
            "192.168.1",
            "not_an_ip",
            "192.168.1.256",
            ""
        ]
        
        initial_count = firewall_monitor.get_statistics()['blocklist_stats']['total_entries']
        
        for invalid_ip in invalid_ips:
            success = firewall_monitor.add_ip_to_blocklist(invalid_ip, "Test invalide")
            assert success == False
        
        # Vérifier qu'aucune IP invalide n'a été ajoutée
        final_count = firewall_monitor.get_statistics()['blocklist_stats']['total_entries']
        assert final_count == initial_count
        
        print(f"✅ IPs invalides rejetées: {len(invalid_ips)} tentatives")

    def test_remove_nonexistent_ip(self, firewall_monitor):
        """Test suppression d'IP non présente"""
        nonexistent_ip = "1.2.3.4"
        
        # Vérifier absence initiale
        assert firewall_monitor.is_ip_blocked(nonexistent_ip) == False
        
        # Tenter suppression
        success = firewall_monitor.remove_ip_from_blocklist(nonexistent_ip)
        assert success == False  # Doit retourner False car IP non trouvée
        
        print(f"✅ IP non existante gérée: {nonexistent_ip}")

    # ===== TESTS MONITORING =====

    def test_start_stop_monitoring(self, firewall_monitor):
        """Test démarrage et arrêt du monitoring"""
        # Vérifier état initial
        stats = firewall_monitor.get_statistics()
        assert stats['monitoring_status'] == 'stopped'
        
        # Démarrer monitoring
        success = firewall_monitor.start_monitoring()
        assert success == True
        
        # Vérifier état actif
        stats = firewall_monitor.get_statistics()
        assert stats['monitoring_status'] == 'active'
        
        # Attendre un peu
        time.sleep(0.2)
        
        # Arrêter monitoring
        firewall_monitor.stop_monitoring()
        
        # Vérifier arrêt
        stats = firewall_monitor.get_statistics()
        assert stats['monitoring_status'] == 'stopped'
        
        print("✅ Cycle démarrage/arrêt monitoring réussi")

    def test_double_start_monitoring(self, firewall_monitor):
        """Test démarrage double du monitoring"""
        # Premier démarrage
        success1 = firewall_monitor.start_monitoring()
        assert success1 == True
        
        # Deuxième démarrage (doit être ignoré)
        success2 = firewall_monitor.start_monitoring()
        assert success2 == False  # Déjà en cours
        
        # Nettoyer
        firewall_monitor.stop_monitoring()
        
        print("✅ Double démarrage géré correctement")

    def test_stop_inactive_monitoring(self, firewall_monitor):
        """Test arrêt du monitoring inactif"""
        # Vérifier état initial (arrêté)
        stats = firewall_monitor.get_statistics()
        assert stats['monitoring_status'] == 'stopped'
        
        # Tenter arrêt (doit être sans effet)
        firewall_monitor.stop_monitoring()
        
        # État doit rester arrêté
        stats = firewall_monitor.get_statistics()
        assert stats['monitoring_status'] == 'stopped'
        
        print("✅ Arrêt monitoring inactif géré")

    def test_event_callback_mechanism(self, firewall_monitor):
        """Test mécanisme de callback pour événements"""
        events_received = []
        
        def test_callback(connection):
            events_received.append(connection)
        
        # Configurer callback
        firewall_monitor.set_event_callback(test_callback)
        
        # Démarrer monitoring
        firewall_monitor.start_monitoring()
        
        # Simuler quelques événements de connexion
        with patch.object(firewall_monitor, '_simulate_connection') as mock_simulate:
            mock_connections = [
                NetworkConnection(
                    source_ip="192.168.1.10",
                    destination_ip="8.8.8.8",
                    destination_port=80,
                    protocol="TCP",
                    is_blocked=False
                ),
                NetworkConnection(
                    source_ip="192.168.1.100",  # IP bloquée
                    destination_ip="malicious.com",
                    destination_port=443,
                    protocol="TCP",
                    is_blocked=True
                )
            ]
            
            # Simuler réception d'événements
            for conn in mock_connections:
                firewall_monitor._process_connection(conn)
        
        # Arrêter monitoring
        firewall_monitor.stop_monitoring()
        
        # Vérifier réception des événements
        assert len(events_received) == 2
        assert events_received[1].is_blocked == True  # IP bloquée
        
        print(f"✅ Callbacks: {len(events_received)} événements reçus")

    # ===== TESTS STATISTIQUES =====

    def test_statistics_tracking(self, firewall_monitor):
        """Test suivi des statistiques"""
        # Démarrer monitoring
        firewall_monitor.start_monitoring()
        
        # Simuler activité
        time.sleep(0.1)
        
        # Obtenir statistiques
        stats = firewall_monitor.get_statistics()
        
        # Vérifier structure des stats
        required_keys = [
            'monitoring_status',
            'blocklist_size',
            'connections_monitored',
            'connections_blocked',
            'uptime_seconds'
        ]
        
        for key in required_keys:
            assert key in stats
        
        # Vérifier types
        assert isinstance(stats['blocklist_size'], int)
        assert isinstance(stats['connections_monitored'], int)
        assert isinstance(stats['connections_blocked'], int)
        assert isinstance(stats['uptime_seconds'], (int, float))
        assert stats['monitoring_status'] in ['active', 'stopped']
        
        firewall_monitor.stop_monitoring()
        
        print(f"✅ Statistiques: {len(required_keys)} métriques trackées")

    def test_connection_counting(self, firewall_monitor):
        """Test comptage des connexions"""
        firewall_monitor.start_monitoring()
        
        initial_stats = firewall_monitor.get_statistics()
        initial_monitored = initial_stats['connections_monitored']
        initial_blocked = initial_stats['connections_blocked']
        
        # Simuler connexions
        test_connections = [
            ("192.168.1.5", "google.com", 80, False),    # Autorisée
            ("192.168.1.100", "evil.com", 443, True),    # Bloquée
            ("10.0.0.25", "facebook.com", 80, False),    # Autorisée
            ("10.0.0.50", "badsite.net", 80, True),      # Bloquée
        ]
        
        for src_ip, dst_ip, port, should_block in test_connections:
            connection = NetworkConnection(
                source_ip=src_ip,
                destination_ip=dst_ip,
                destination_port=port,
                protocol="TCP",
                is_blocked=should_block
            )
            firewall_monitor._process_connection(connection)
        
        # Vérifier comptages
        final_stats = firewall_monitor.get_statistics()
        
        assert final_stats['connections_monitored'] == initial_monitored + len(test_connections)
        assert final_stats['connections_blocked'] == initial_blocked + 2  # 2 connexions bloquées
        
        firewall_monitor.stop_monitoring()
        
        print(f"✅ Comptage: {len(test_connections)} connexions, 2 bloquées")

    # ===== TESTS GESTION D'ERREURS =====

    def test_corrupted_blocklist_file(self, temp_dir):
        """Test gestion fichier blocklist corrompu"""
        # Créer fichier JSON invalide
        corrupted_file = os.path.join(temp_dir, 'corrupted_blocklist.json')
        with open(corrupted_file, 'w') as f:
            f.write("{ invalid json content }")
        
        config = {
            'firewall': {
                'blocklist_file': corrupted_file,
                'log_file': os.path.join(temp_dir, 'fw.log'),
                'enable_raw_socket': False
            },
            'logging': {'level': 'DEBUG'}
        }
        
        # Créer moniteur (doit gérer l'erreur gracieusement)
        monitor = FirewallMonitor(config)
        
        # Doit créer blocklist vide
        stats = monitor.get_statistics()
        assert stats['blocklist_size'] == 0
        
        print("✅ Fichier corrompu géré - blocklist vide créée")

    def test_readonly_blocklist_file(self, temp_dir):
        """Test fichier blocklist en lecture seule"""
        readonly_file = os.path.join(temp_dir, 'readonly_blocklist.json')
        
        # Créer fichier initial
        import json
        with open(readonly_file, 'w') as f:
            json.dump({}, f)
        
        # Rendre readonly (sur Unix seulement)
        if os.name != 'nt':
            os.chmod(readonly_file, 0o444)
        
        config = {
            'firewall': {
                'blocklist_file': readonly_file,
                'log_file': os.path.join(temp_dir, 'fw.log'),
                'enable_raw_socket': False
            },
            'logging': {'level': 'DEBUG'}
        }
        
        monitor = FirewallMonitor(config)
        
        # Tenter ajout IP (doit échouer gracieusement)
        if os.name != 'nt':
            success = monitor.add_ip_to_blocklist("1.2.3.4", "Test readonly")
            assert success == False
        
        print("✅ Fichier readonly géré")

    def test_missing_blocklist_directory(self):
        """Test répertoire blocklist inexistant"""
        nonexistent_path = "/path/that/does/not/exist/blocklist.json"
        
        config = {
            'firewall': {
                'blocklist_file': nonexistent_path,
                'log_file': '/tmp/fw.log',
                'enable_raw_socket': False
            },
            'logging': {'level': 'DEBUG'}
        }
        
        # Doit créer moniteur avec blocklist vide
        monitor = FirewallMonitor(config)
        stats = monitor.get_statistics()
        assert stats['blocklist_size'] == 0
        
        print("✅ Répertoire inexistant géré")

    # ===== TESTS PERFORMANCE ET STRESS =====

    def test_large_blocklist_performance(self, firewall_monitor):
        """Test performance avec grande blocklist"""
        print("🚀 Test performance - Ajout de 1000 IPs...")
        
        start_time = time.time()
        
        # Ajouter 1000 IPs
        for i in range(1000):
            ip = f"10.{(i//256)%256}.{i%256}.{i%256}"
            success = firewall_monitor.add_ip_to_blocklist(ip, f"Test batch {i}")
            assert success == True
        
        add_duration = time.time() - start_time
        
        # Vérifier ajouts
        stats = firewall_monitor.get_statistics()
        assert stats['blocklist_size'] == 1002  # 2 initiales + 1000
        
        # Test performance des vérifications
        test_ips = [f"10.0.{i}.{i}" for i in range(100)]
        
        start_time = time.time()
        for ip in test_ips:
            firewall_monitor.is_ip_blocked(ip)
        check_duration = time.time() - start_time
        
        print(f"📊 Performance:")
        print(f"   Ajout 1000 IPs: {add_duration:.2f}s ({1000/add_duration:.0f} IPs/s)")
        print(f"   Vérif 100 IPs: {check_duration:.3f}s ({100/check_duration:.0f} vérifs/s)")
        
        # Assertions de performance
        assert add_duration < 10.0  # Moins de 10s pour 1000 ajouts
        assert check_duration < 1.0  # Moins de 1s pour 100 vérifications

    def test_concurrent_monitoring(self, firewall_monitor):
        """Test monitoring concurrent (simulation)"""
        firewall_monitor.start_monitoring()
        
        events_received = []
        
        def event_handler(connection):
            events_received.append(connection)
        
        firewall_monitor.set_event_callback(event_handler)
        
        # Simuler connexions concurrentes
        def simulate_connections(thread_id):
            for i in range(10):
                connection = NetworkConnection(
                    source_ip=f"192.168.{thread_id}.{i}",
                    destination_ip="8.8.8.8",
                    destination_port=80 + i,
                    protocol="TCP",
                    is_blocked=(i % 3 == 0)  # Bloquer 1 sur 3
                )
                firewall_monitor._process_connection(connection)
                time.sleep(0.01)
        
        # Lancer 3 threads simulant connexions
        threads = []
        for t in range(3):
            thread = threading.Thread(target=simulate_connections, args=(t,))
            threads.append(thread)
            thread.start()
        
        # Attendre fin des threads
        for thread in threads:
            thread.join()
        
        firewall_monitor.stop_monitoring()
        
        # Vérifier résultats
        total_connections = len(events_received)
        blocked_connections = sum(1 for conn in events_received if conn.is_blocked)
        
        assert total_connections == 30  # 3 threads × 10 connexions
        assert blocked_connections == 10  # 1 sur 3 bloquée × 30
        
        print(f"✅ Concurrent: {total_connections} connexions, {blocked_connections} bloquées")

    # ===== TEST CLASSES CONNECTION =====

    def test_connection_dataclass(self):
        """Test de la classe NetworkConnection"""
        from datetime import datetime
        
        # Créer connexion avec valeurs par défaut
        conn = NetworkConnection(
            source_ip="192.168.1.10",
            destination_ip="8.8.8.8",
            destination_port=53,
            protocol="UDP"
        )
        
        # Vérifier valeurs par défaut
        assert conn.is_blocked == False
        assert isinstance(conn.timestamp, datetime)
        
        # Créer connexion bloquée
        blocked_conn = NetworkConnection(
            source_ip="10.0.0.1",
            destination_ip="malicious.com",
            destination_port=443,
            protocol="TCP",
            is_blocked=True
        )
        
        assert blocked_conn.is_blocked == True
        
        print("✅ Classe NetworkConnection validée")

    # ===== TESTS UTILITAIRES =====

    def test_ip_validation_utility(self):
        """Test fonction de validation d'IP"""
        valid_ips = [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "8.8.8.8",
            "127.0.0.1",
            "255.255.255.255",
            "0.0.0.0"
        ]
        
        invalid_ips = [
            "256.1.1.1",
            "192.168.1",
            "192.168.1.1.1",
            "not_an_ip",
            "",
            "192.168.-1.1",
            "192.168.1.256"
        ]
        
        for ip in valid_ips:
            assert is_valid_ip(ip) == True, f"IP valide rejetée: {ip}"
        
        for ip in invalid_ips:
            assert is_valid_ip(ip) == False, f"IP invalide acceptée: {ip}"
        
        print(f"✅ Validation IP: {len(valid_ips)} valides, {len(invalid_ips)} invalides")


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v", "--tb=short"])