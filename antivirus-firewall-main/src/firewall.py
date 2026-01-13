"""
Module Firewall Monitor pour le blocage de trafic réseau par IP
Implémente un firewall basique basé sur des listes de blocage

Ce module constitue la partie firewall du projet de cybersécurité.
Il surveille le trafic réseau et bloque les connexions depuis/vers
des adresses IP spécifiées dans une liste de blocage.

Fonctionnalités implémentées:
- Monitoring du trafic réseau (simulation pour Windows)
- Blocage basé sur liste d'IPs (blocklist)
- Logging détaillé des connexions autorisées/bloquées
- Ajout dynamique d'IPs à la blocklist
- Support IPv4 avec possibilité d'extension IPv6
- Mode simulation pour développement sans privilèges admin

Limitations assumées (contexte académique):
- Monitoring simulé sur Windows (raw sockets nécessitent admin)
- Pas de DPI (Deep Packet Inspection)
- Filtrage simple par IP source/destination
- Pas d'intégration avec Windows Firewall natif

Note technique:
Sur un système de production, ce firewall nécessiterait des privilèges
administrateur et une intégration avec l'API Windows Filtering Platform
ou iptables sur Linux. Pour ce projet académique, nous utilisons une
simulation qui reste pédagogiquement pertinente.
"""

import json
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Set, Optional, Tuple, Any, Callable
import logging
import ipaddress

# Imports locaux du projet
from .utils import is_valid_ip, is_private_ip, check_admin_privileges, get_network_interfaces
from .logger import log_security_event


@dataclass
class NetworkConnection:
    """
    Représente une connexion réseau détectée.
    
    Cette structure encapsule toutes les informations pertinentes
    d'une connexion pour faciliter l'analyse et le logging.
    """
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str  # 'TCP', 'UDP', etc.
    direction: str  # 'inbound', 'outbound'
    is_blocked: bool = False
    block_reason: Optional[str] = None
    packet_size: int = 0


class BlockList:
    """
    Gestionnaire de la liste des IPs bloquées.
    
    Cette classe encapsule la gestion de la blocklist avec:
    - Chargement/sauvegarde depuis fichier JSON
    - Ajout/suppression dynamique d'IPs
    - Support des plages CIDR (optionnel)
    - Thread-safety pour modifications concurrentes
    """
    
    def __init__(self, blocklist_file: str):
        """
        Initialise la liste de blocage.
        
        Args:
            blocklist_file: Chemin vers le fichier JSON de blocklist
        """
        self.blocklist_file = blocklist_file
        self.blocked_ips: Set[str] = set()
        self.blocked_networks: List[ipaddress.IPv4Network] = []
        self._last_modified = 0
        self._lock = threading.RLock()  # Verrou pour thread-safety
        
        # Métadonnées pour chaque IP bloquée
        self.ip_metadata: Dict[str, Dict[str, Any]] = {}
        
        self.load_blocklist()
    
    def load_blocklist(self) -> int:
        """
        Charge la blocklist depuis le fichier JSON.
        
        Format attendu:
        {
            "blocked_ips": ["192.168.1.100", "10.0.0.50"],
            "blocked_networks": ["192.168.1.0/24"],
            "metadata": {
                "192.168.1.100": {
                    "reason": "Activité suspecte",
                    "added_date": "2024-12-04T10:30:00",
                    "added_by": "admin"
                }
            }
        }
        
        Returns:
            int: Nombre d'entrées chargées
        """
        with self._lock:
            try:
                # Vérifier si le fichier existe et s'il a été modifié
                if not os.path.exists(self.blocklist_file):
                    self._create_default_blocklist()
                
                current_mtime = os.path.getmtime(self.blocklist_file)
                if current_mtime <= self._last_modified:
                    return len(self.blocked_ips) + len(self.blocked_networks)
                
                # Charger le fichier JSON
                with open(self.blocklist_file, 'r', encoding='utf-8') as file:
                    data = json.load(file)
                
                # Réinitialiser les listes
                self.blocked_ips.clear()
                self.blocked_networks.clear()
                self.ip_metadata.clear()
                
                # Charger les IPs individuelles
                for ip in data.get('blocked_ips', []):
                    if is_valid_ip(ip):
                        self.blocked_ips.add(ip)
                    else:
                        logging.getLogger('firewall').warning(f"IP invalide ignorée: {ip}")
                
                # Charger les plages réseau (CIDR)
                for network in data.get('blocked_networks', []):
                    try:
                        self.blocked_networks.append(ipaddress.IPv4Network(network, strict=False))
                    except ipaddress.AddressValueError:
                        logging.getLogger('firewall').warning(f"Réseau invalide ignoré: {network}")
                
                # Charger les métadonnées
                self.ip_metadata = data.get('metadata', {})
                
                self._last_modified = current_mtime
                total_entries = len(self.blocked_ips) + len(self.blocked_networks)
                
                logging.getLogger('firewall').info(
                    f"Blocklist mise à jour: {len(self.blocked_ips)} IPs, "
                    f"{len(self.blocked_networks)} réseaux"
                )
                
                return total_entries
                
            except (IOError, json.JSONDecodeError) as e:
                logging.getLogger('firewall').error(
                    f"Erreur lors du chargement de la blocklist: {e}"
                )
                return 0
    
    def _create_default_blocklist(self) -> None:
        """Crée une blocklist par défaut avec quelques exemples."""
        default_data = {
            "blocked_ips": [
                "192.168.1.100",  # Exemple d'IP suspecte locale
                "10.0.0.99",      # Exemple d'IP de test
                "127.0.0.2"       # Exemple localhost modifié
            ],
            "blocked_networks": [
                "192.168.100.0/24"  # Exemple de réseau bloqué
            ],
            "metadata": {
                "192.168.1.100": {
                    "reason": "Activité suspecte détectée",
                    "added_date": datetime.now().isoformat(),
                    "added_by": "system",
                    "threat_level": "medium"
                }
            }
        }
        
        try:
            import os
            os.makedirs(os.path.dirname(self.blocklist_file), exist_ok=True)
            with open(self.blocklist_file, 'w', encoding='utf-8') as file:
                json.dump(default_data, file, indent=2, ensure_ascii=False)
            
            logging.getLogger('firewall').info(
                f"Blocklist par défaut créée: {self.blocklist_file}"
            )
        except Exception as e:
            logging.getLogger('firewall').error(
                f"Impossible de créer la blocklist par défaut: {e}"
            )
    
    def is_blocked(self, ip_address: str) -> Tuple[bool, Optional[str]]:
        """
        Vérifie si une adresse IP est bloquée.
        
        Args:
            ip_address: Adresse IP à vérifier
            
        Returns:
            tuple: (is_blocked, block_reason)
        """
        with self._lock:
            # Vérifier IP directe
            if ip_address in self.blocked_ips:
                reason = self.ip_metadata.get(ip_address, {}).get('reason', 'IP bloquée')
                return True, reason
            
            # Vérifier plages réseau
            try:
                ip_obj = ipaddress.IPv4Address(ip_address)
                for network in self.blocked_networks:
                    if ip_obj in network:
                        return True, f"IP dans réseau bloqué {network}"
            except ipaddress.AddressValueError:
                pass
            
            return False, None
    
    def add_ip(self, ip_address: str, reason: str = "Ajout manuel", 
              added_by: str = "user", save_to_file: bool = True) -> bool:
        """
        Ajoute une IP à la blocklist.
        
        Args:
            ip_address: IP à bloquer
            reason: Raison du blocage
            added_by: Qui a ajouté l'IP
            save_to_file: Sauvegarder dans le fichier
            
        Returns:
            bool: True si ajout réussi
        """
        if not is_valid_ip(ip_address):
            return False
        
        with self._lock:
            self.blocked_ips.add(ip_address)
            
            # Ajouter les métadonnées
            self.ip_metadata[ip_address] = {
                'reason': reason,
                'added_date': datetime.now().isoformat(),
                'added_by': added_by,
                'threat_level': 'medium'
            }
            
            if save_to_file:
                self._save_blocklist()
            
            logging.getLogger('firewall').info(
                f"IP ajoutée à la blocklist: {ip_address} (raison: {reason})"
            )
            
            return True
    
    def remove_ip(self, ip_address: str, save_to_file: bool = True) -> bool:
        """
        Retire une IP de la blocklist.
        
        Args:
            ip_address: IP à débloquer
            save_to_file: Sauvegarder dans le fichier
            
        Returns:
            bool: True si suppression réussie
        """
        with self._lock:
            if ip_address in self.blocked_ips:
                self.blocked_ips.remove(ip_address)
                self.ip_metadata.pop(ip_address, None)
                
                if save_to_file:
                    self._save_blocklist()
                
                logging.getLogger('firewall').info(f"IP retirée de la blocklist: {ip_address}")
                return True
            
            return False
    
    def _save_blocklist(self) -> bool:
        """
        Sauvegarde la blocklist dans le fichier JSON.
        
        Returns:
            bool: True si sauvegarde réussie
        """
        try:
            data = {
                'blocked_ips': list(self.blocked_ips),
                'blocked_networks': [str(net) for net in self.blocked_networks],
                'metadata': self.ip_metadata,
                'last_updated': datetime.now().isoformat()
            }
            
            with open(self.blocklist_file, 'w', encoding='utf-8') as file:
                json.dump(data, file, indent=2, ensure_ascii=False)
            
            return True
            
        except Exception as e:
            logging.getLogger('firewall').error(f"Impossible de sauvegarder la blocklist: {e}")
            return False
    
    def get_stats(self) -> Dict[str, int]:
        """Retourne des statistiques sur la blocklist."""
        with self._lock:
            return {
                'total_blocked_ips': len(self.blocked_ips),
                'total_blocked_networks': len(self.blocked_networks),
                'total_entries': len(self.blocked_ips) + len(self.blocked_networks)
            }


class FirewallMonitor:
    """
    Moniteur firewall pour surveillance et blocage du trafic réseau.
    
    Ce moniteur implémente une surveillance réseau avec:
    - Détection des connexions (simulation sur Windows)
    - Blocage basé sur liste d'IPs
    - Logging détaillé
    - Statistiques en temps réel
    - Thread de monitoring en arrière-plan
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialise le moniteur firewall.
        
        Args:
            config: Configuration complète du projet
        """
        self.config = config
        self.firewall_config = config.get('firewall', {})
        
        # Initialiser la blocklist
        blocklist_file = self.firewall_config.get('blocklist_file', 'data/blocklist.json')
        self.blocklist = BlockList(blocklist_file)
        
        # Configuration du monitoring
        self.monitor_interface = self.firewall_config.get('monitor_interface', '0.0.0.0')
        self.enable_raw_socket = self.firewall_config.get('enable_raw_socket', False)
        self.log_all_connections = self.firewall_config.get('log_all_connections', True)
        
        # État du monitoring
        self.is_monitoring = False
        self.monitor_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        
        # Statistiques
        self.stats = {
            'connections_monitored': 0,
            'connections_blocked': 0,
            'connections_allowed': 0,
            'monitoring_start_time': 0,
            'last_activity': 0,
            'ips_blocked_count': 0,
            'packets_analyzed': 0
        }
        
        # Logger
        self.logger = logging.getLogger('firewall')
        
        # Cache pour éviter les logs répétitifs
        self.connection_cache: Dict[str, datetime] = {}
        self.cache_duration = timedelta(minutes=1)
        
        # Callback pour événements (optionnel)
        self.event_callback: Optional[Callable[[NetworkConnection], None]] = None
    
    def set_event_callback(self, callback: Callable[[NetworkConnection], None]) -> None:
        """
        Définit un callback pour les événements de connexion.
        
        Args:
            callback: Fonction appelée pour chaque connexion détectée
        """
        self.event_callback = callback
    
    def start_monitoring(self) -> bool:
        """
        Démarre le monitoring réseau en arrière-plan.
        
        Returns:
            bool: True si démarrage réussi
        """
        if self.is_monitoring:
            self.logger.warning("Le monitoring est déjà en cours")
            return True
        
        # Vérifier les privilèges si raw socket demandé
        if self.enable_raw_socket and not check_admin_privileges():
            self.logger.warning(
                "Privilèges administrateur requis pour raw sockets. "
                "Mode simulation activé."
            )
            self.enable_raw_socket = False
        
        # Charger la blocklist
        entries_loaded = self.blocklist.load_blocklist()
        self.logger.info(f"Blocklist chargée: {entries_loaded} entrées")
        
        # Démarrer le thread de monitoring
        self._stop_event.clear()
        self.stats['monitoring_start_time'] = time.time()
        
        if self.enable_raw_socket:
            self.monitor_thread = threading.Thread(target=self._monitor_raw_socket, daemon=True)
        else:
            self.monitor_thread = threading.Thread(target=self._monitor_simulation, daemon=True)
        
        self.monitor_thread.start()
        self.is_monitoring = True
        
        self.logger.info(
            f"Monitoring firewall démarré "
            f"(mode: {'raw socket' if self.enable_raw_socket else 'simulation'})"
        )
        
        return True
    
    def stop_monitoring(self) -> None:
        """Arrête le monitoring réseau."""
        if not self.is_monitoring:
            return
        
        self.logger.info("Arrêt du monitoring firewall...")
        
        self._stop_event.set()
        self.is_monitoring = False
        
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=5.0)
        
        monitoring_duration = time.time() - self.stats['monitoring_start_time']
        self.logger.info(
            f"Monitoring arrêté. Durée: {monitoring_duration:.1f}s, "
            f"Connexions: {self.stats['connections_monitored']}, "
            f"Bloquées: {self.stats['connections_blocked']}"
        )
    
    def _monitor_raw_socket(self) -> None:
        """
        Monitoring réel avec raw socket (nécessite privilèges admin).
        
        Note: Cette implémentation est simplifiée pour le projet académique.
        Un vrai firewall utiliserait des APIs plus sophistiquées.
        """
        try:
            # Créer un raw socket pour TCP
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.bind((self.monitor_interface, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            
            self.logger.info("Raw socket créé, monitoring du trafic TCP...")
            
            while not self._stop_event.is_set():
                try:
                    # Recevoir un paquet (timeout pour vérifier stop_event)
                    sock.settimeout(1.0)
                    packet_data, addr = sock.recvfrom(65536)
                    
                    # Analyser l'en-tête IP
                    connection = self._parse_ip_packet(packet_data, addr[0])
                    if connection:
                        self._process_connection(connection)
                    
                except socket.timeout:
                    continue  # Timeout normal, continuer
                except Exception as e:
                    self.logger.error(f"Erreur lors de la réception de paquet: {e}")
                    break
        
        except Exception as e:
            self.logger.error(f"Impossible de créer le raw socket: {e}")
            # Fallback vers simulation
            self._monitor_simulation()
        
        finally:
            try:
                sock.close()
            except:
                pass
    
    def _monitor_simulation(self) -> None:
        """
        Mode simulation pour développement/test sans privilèges admin.
        
        Cette simulation génère du trafic fictif pour tester la logique
        de blocage et permettre le développement sans contraintes système.
        """
        self.logger.info("Mode simulation activé - génération de trafic fictif")
        
        # IPs de test pour simulation
        test_ips = [
            '192.168.1.100',   # Dans la blocklist par défaut
            '192.168.1.50',    # IP locale normale
            '8.8.8.8',         # DNS Google (externe)
            '10.0.0.99',       # Dans la blocklist
            '172.16.1.10',     # IP privée
            '203.0.113.1',     # IP publique de test
        ]
        
        ports = [80, 443, 22, 3389, 21, 25, 53, 8080]
        protocols = ['TCP', 'UDP']
        
        import random
        
        while not self._stop_event.is_set():
            try:
                # Générer une connexion fictive
                source_ip = random.choice(test_ips)
                dest_ip = '192.168.1.10'  # IP locale fictive
                source_port = random.randint(1024, 65535)
                dest_port = random.choice(ports)
                protocol = random.choice(protocols)
                
                connection = NetworkConnection(
                    timestamp=datetime.now(),
                    source_ip=source_ip,
                    destination_ip=dest_ip,
                    source_port=source_port,
                    destination_port=dest_port,
                    protocol=protocol,
                    direction='inbound',
                    packet_size=random.randint(64, 1500)
                )
                
                self._process_connection(connection)
                
                # Attendre entre 0.5 et 3 secondes pour la prochaine connexion
                wait_time = random.uniform(0.5, 3.0)
                if self._stop_event.wait(wait_time):
                    break
                
            except Exception as e:
                self.logger.error(f"Erreur dans la simulation: {e}")
                break
    
    def _parse_ip_packet(self, packet_data: bytes, source_ip: str) -> Optional[NetworkConnection]:
        """
        Parse un paquet IP pour extraire les informations de connexion.
        
        Args:
            packet_data: Données brutes du paquet
            source_ip: IP source du paquet
            
        Returns:
            NetworkConnection: Objet connexion ou None si parsing échoue
            
        Note: Implémentation simplifiée pour projet académique
        """
        try:
            # Parser l'en-tête IP (20 bytes minimum)
            if len(packet_data) < 20:
                return None
            
            # Extraire les champs de l'en-tête IP
            ip_header = struct.unpack('!BBHHHBBH4s4s', packet_data[:20])
            
            version_ihl = ip_header[0]
            version = version_ihl >> 4
            ihl = (version_ihl & 0xF) * 4  # Internet Header Length
            
            if version != 4:  # IPv4 seulement
                return None
            
            protocol = ip_header[6]
            source_addr = socket.inet_ntoa(ip_header[8])
            dest_addr = socket.inet_ntoa(ip_header[9])
            
            # Parser l'en-tête de transport (TCP/UDP)
            if protocol == socket.IPPROTO_TCP and len(packet_data) >= ihl + 4:
                # En-tête TCP - extraire les ports
                tcp_header = struct.unpack('!HH', packet_data[ihl:ihl+4])
                source_port = tcp_header[0]
                dest_port = tcp_header[1]
                protocol_name = 'TCP'
            elif protocol == socket.IPPROTO_UDP and len(packet_data) >= ihl + 4:
                # En-tête UDP - extraire les ports
                udp_header = struct.unpack('!HH', packet_data[ihl:ihl+4])
                source_port = udp_header[0]
                dest_port = udp_header[1]
                protocol_name = 'UDP'
            else:
                # Autres protocoles - utiliser port 0
                source_port = 0
                dest_port = 0
                protocol_name = 'OTHER'
            
            return NetworkConnection(
                timestamp=datetime.now(),
                source_ip=source_addr,
                destination_ip=dest_addr,
                source_port=source_port,
                destination_port=dest_port,
                protocol=protocol_name,
                direction='inbound',  # Simplifié pour ce projet
                packet_size=len(packet_data)
            )
            
        except Exception as e:
            self.logger.debug(f"Erreur parsing paquet: {e}")
            return None
    
    def _process_connection(self, connection: NetworkConnection) -> None:
        """
        Traite une connexion détectée (blocage, logging, etc.).
        
        Args:
            connection: Connexion à traiter
        """
        self.stats['connections_monitored'] += 1
        self.stats['packets_analyzed'] += 1
        self.stats['last_activity'] = time.time()
        
        # Vérifier si l'IP source est bloquée
        is_blocked, block_reason = self.blocklist.is_blocked(connection.source_ip)
        
        connection.is_blocked = is_blocked
        connection.block_reason = block_reason
        
        if is_blocked:
            self.stats['connections_blocked'] += 1
            self._handle_blocked_connection(connection)
        else:
            self.stats['connections_allowed'] += 1
            self._handle_allowed_connection(connection)
        
        # Callback pour traitement externe
        if self.event_callback:
            self.event_callback(connection)
    
    def _handle_blocked_connection(self, connection: NetworkConnection) -> None:
        """
        Gère une connexion bloquée.
        
        Args:
            connection: Connexion bloquée
        """
        # Éviter les logs répétitifs pour la même IP
        cache_key = f"{connection.source_ip}:{connection.destination_port}"
        now = datetime.now()
        
        if cache_key in self.connection_cache:
            if now - self.connection_cache[cache_key] < self.cache_duration:
                return  # Skip logging pour cette connexion
        
        self.connection_cache[cache_key] = now
        
        # Logger la connexion bloquée
        self.logger.warning(
            f"CONNEXION BLOQUÉE: {connection.source_ip}:{connection.source_port} -> "
            f"{connection.destination_ip}:{connection.destination_port} "
            f"({connection.protocol}) - Raison: {connection.block_reason}"
        )
        
        # Log événement de sécurité
        log_security_event(
            'firewall', 'CONNECTION_BLOCKED',
            {
                'source_ip': connection.source_ip,
                'destination_ip': connection.destination_ip,
                'source_port': connection.source_port,
                'destination_port': connection.destination_port,
                'protocol': connection.protocol,
                'reason': connection.block_reason,
                'direction': connection.direction,
                'packet_size': connection.packet_size
            },
            'WARNING'
        )
        
        # Nettoyer le cache périodiquement
        self._cleanup_connection_cache()
    
    def _handle_allowed_connection(self, connection: NetworkConnection) -> None:
        """
        Gère une connexion autorisée.
        
        Args:
            connection: Connexion autorisée
        """
        # Logger seulement si configuré pour loguer toutes les connexions
        if self.log_all_connections:
            self.logger.debug(
                f"Connexion autorisée: {connection.source_ip}:{connection.source_port} -> "
                f"{connection.destination_ip}:{connection.destination_port} ({connection.protocol})"
            )
        
        # Log événement de sécurité pour connexions importantes
        if connection.destination_port in [22, 3389, 21, 23]:  # Ports critiques
            log_security_event(
                'firewall', 'CONNECTION_ALLOWED',
                {
                    'source_ip': connection.source_ip,
                    'destination_port': connection.destination_port,
                    'protocol': connection.protocol,
                    'service': self._get_service_name(connection.destination_port)
                },
                'INFO'
            )
    
    def _cleanup_connection_cache(self) -> None:
        """Nettoie le cache des connexions anciennes."""
        if len(self.connection_cache) > 1000:  # Limiter la taille du cache
            now = datetime.now()
            expired_keys = [
                key for key, timestamp in self.connection_cache.items()
                if now - timestamp > self.cache_duration * 2
            ]
            for key in expired_keys:
                self.connection_cache.pop(key, None)
    
    def _get_service_name(self, port: int) -> str:
        """
        Retourne le nom du service pour un port donné.
        
        Args:
            port: Numéro de port
            
        Returns:
            str: Nom du service ou 'unknown'
        """
        services = {
            22: 'SSH',
            23: 'Telnet', 
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            993: 'IMAPS',
            995: 'POP3S',
            3389: 'RDP',
            21: 'FTP',
            8080: 'HTTP-ALT'
        }
        return services.get(port, 'unknown')
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Retourne les statistiques de monitoring.
        
        Returns:
            dict: Statistiques complètes
        """
        uptime = time.time() - self.stats['monitoring_start_time'] if self.is_monitoring else 0
        
        return {
            'monitoring_status': 'active' if self.is_monitoring else 'stopped',
            'uptime_seconds': uptime,
            'connections_monitored': self.stats['connections_monitored'],
            'connections_blocked': self.stats['connections_blocked'], 
            'connections_allowed': self.stats['connections_allowed'],
            'block_rate': self.stats['connections_blocked'] / max(self.stats['connections_monitored'], 1),
            'connections_per_second': self.stats['connections_monitored'] / max(uptime, 1),
            'last_activity_ago': time.time() - self.stats['last_activity'] if self.stats['last_activity'] > 0 else 0,
            'blocklist_stats': self.blocklist.get_stats(),
            'cache_size': len(self.connection_cache)
        }
    
    def add_ip_to_blocklist(self, ip_address: str, reason: str = "Ajout manuel") -> bool:
        """
        Ajoute une IP à la blocklist.
        
        Args:
            ip_address: IP à bloquer
            reason: Raison du blocage
            
        Returns:
            bool: True si ajout réussi
        """
        success = self.blocklist.add_ip(ip_address, reason, "firewall_monitor")
        if success:
            self.stats['ips_blocked_count'] += 1
        return success
    
    def remove_ip_from_blocklist(self, ip_address: str) -> bool:
        """
        Retire une IP de la blocklist.
        
        Args:
            ip_address: IP à débloquer
            
        Returns:
            bool: True si suppression réussie
        """
        return self.blocklist.remove_ip(ip_address)
    
    def get_recent_connections(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Retourne les connexions récentes (simulation basique).
        
        Args:
            limit: Nombre maximum de connexions à retourner
            
        Returns:
            list: Liste des connexions récentes
            
        Note: Dans un vrai firewall, ceci serait stocké en base
        """
        # Pour ce projet académique, on retourne des données simulées
        return [
            {
                'timestamp': datetime.now().isoformat(),
                'source_ip': '192.168.1.100',
                'destination_port': 443,
                'protocol': 'TCP',
                'status': 'blocked',
                'reason': 'IP dans blocklist'
            }
        ]


# Fonction helper pour créer et configurer un moniteur firewall
def create_firewall_monitor(config: Dict[str, Any]) -> FirewallMonitor:
    """
    Factory function pour créer un moniteur firewall configuré.
    
    Args:
        config: Configuration du projet
        
    Returns:
        FirewallMonitor: Instance configurée
    """
    return FirewallMonitor(config)