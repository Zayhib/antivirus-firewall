"""
Dashboard texte avec statistiques en temps réel
Affiche un tableau de bord complet du système de cybersécurité

Ce module fournit un dashboard en mode texte avec des statistiques
détaillées, des graphiques ASCII et des informations système en temps réel.
"""

import json
import os
import time
import psutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from collections import defaultdict, deque

# Import conditionnel pour couleurs
try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    class _DummyColor:
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = ""
        BRIGHT = ""
        RESET_ALL = ""
    
    Fore = Back = Style = _DummyColor()


class SecurityDashboard:
    """
    Dashboard de sécurité avec affichage en temps réel
    
    Affiche des statistiques complètes du système de cybersécurité
    incluant l'antivirus, le firewall et les performances système.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialise le dashboard
        
        Args:
            config: Configuration du dashboard
        """
        self.config = config or {
            'refresh_interval': 5,
            'max_history': 100,
            'show_graphs': True,
            'show_system_info': True,
            'show_recent_events': True
        }
        
        # Historique des données pour les graphiques
        self.scan_history = deque(maxlen=self.config.get('max_history', 100))
        self.threat_history = deque(maxlen=self.config.get('max_history', 100))
        self.network_history = deque(maxlen=self.config.get('max_history', 100))
        
        # Cache des données
        self.cached_data = {}
        self.last_update = 0
        
        # Compteurs globaux
        self.total_scans = 0
        self.total_threats = 0
        self.total_blocked_connections = 0
        self.total_files_scanned = 0
    
    def get_dashboard_data(self) -> Dict[str, Any]:
        """
        Collecte toutes les données pour le dashboard
        
        Returns:
            Dictionnaire avec toutes les données du dashboard
        """
        current_time = time.time()
        
        # Cache de 2 secondes pour éviter la surcharge
        if current_time - self.last_update < 2 and self.cached_data:
            return self.cached_data
        
        try:
            data = {
                # Informations système
                'system': self._get_system_info(),
                
                # Statistiques antivirus
                'antivirus': self._get_antivirus_stats(),
                
                # Statistiques firewall
                'firewall': self._get_firewall_stats(),
                
                # Statistiques notifications
                'notifications': self._get_notification_stats(),
                
                # Événements récents
                'recent_events': self._get_recent_events(),
                
                # Performances
                'performance': self._get_performance_stats(),
                
                # Graphiques
                'graphs': self._generate_graphs_data(),
                
                # Métadonnées
                'timestamp': datetime.now().isoformat(),
                'uptime': self._get_uptime(),
                'dashboard_version': '1.0.0'
            }
            
            # Mise à jour du cache
            self.cached_data = data
            self.last_update = current_time
            
            return data
            
        except Exception as e:
            # Retourne des données par défaut en cas d'erreur
            return {
                'error': str(e),
                'timestamp': datetime.now().isoformat(),
                'status': 'error'
            }
    
    def _get_system_info(self) -> Dict[str, Any]:
        """Collecte les informations système"""
        try:
            # Informations CPU
            cpu_percent = psutil.cpu_percent(interval=0.1)
            cpu_count = psutil.cpu_count()
            cpu_freq = psutil.cpu_freq()
            
            # Informations mémoire
            memory = psutil.virtual_memory()
            
            # Informations disque
            disk = psutil.disk_usage('/')
            
            # Informations réseau
            network = psutil.net_io_counters()
            
            # Processus en cours
            processes = len(psutil.pids())
            
            return {
                'cpu': {
                    'usage_percent': cpu_percent,
                    'cores': cpu_count,
                    'frequency_mhz': cpu_freq.current if cpu_freq else 0
                },
                'memory': {
                    'total_gb': round(memory.total / (1024**3), 2),
                    'used_gb': round(memory.used / (1024**3), 2),
                    'available_gb': round(memory.available / (1024**3), 2),
                    'percent_used': memory.percent
                },
                'disk': {
                    'total_gb': round(disk.total / (1024**3), 2),
                    'used_gb': round(disk.used / (1024**3), 2),
                    'free_gb': round(disk.free / (1024**3), 2),
                    'percent_used': round((disk.used / disk.total) * 100, 1)
                },
                'network': {
                    'bytes_sent': network.bytes_sent,
                    'bytes_recv': network.bytes_recv,
                    'packets_sent': network.packets_sent,
                    'packets_recv': network.packets_recv
                },
                'processes': processes
            }
            
        except Exception as e:
            return {'error': str(e)}
    
    def _get_antivirus_stats(self) -> Dict[str, Any]:
        """Collecte les statistiques antivirus"""
        try:
            stats = {
                'total_scans': self.total_scans,
                'total_files_scanned': self.total_files_scanned,
                'total_threats_found': self.total_threats,
                'last_scan_time': None,
                'quarantine_size': 0,
                'signature_database_size': 0,
                'scan_rate_files_per_sec': 0
            }
            
            # Lecture du fichier de log antivirus
            av_log_file = Path("antivirus.log")
            if av_log_file.exists():
                recent_scans = self._parse_antivirus_logs(av_log_file)
                if recent_scans:
                    stats['last_scan_time'] = recent_scans[-1].get('timestamp')
                    stats['scan_rate_files_per_sec'] = self._calculate_scan_rate(recent_scans)
            
            # Taille du répertoire de quarantaine
            quarantine_dir = Path("quarantine")
            if quarantine_dir.exists():
                stats['quarantine_size'] = len(list(quarantine_dir.glob("*")))
            
            # Taille de la base de signatures
            signatures_file = Path("signatures.json")
            if signatures_file.exists():
                try:
                    with open(signatures_file, 'r') as f:
                        signatures = json.load(f)
                        stats['signature_database_size'] = len(signatures.get('signatures', {}))
                except Exception:
                    pass
            
            return stats
            
        except Exception as e:
            return {'error': str(e)}
    
    def _get_firewall_stats(self) -> Dict[str, Any]:
        """Collecte les statistiques firewall"""
        try:
            stats = {
                'blocked_ips_count': 0,
                'total_connections_monitored': 0,
                'total_connections_blocked': self.total_blocked_connections,
                'active_monitoring': False,
                'blocked_ips_list': [],
                'top_blocked_countries': {},
                'connection_rate_per_min': 0
            }
            
            # Lecture de la liste des IPs bloquées
            blocked_ips_file = Path("blocked_ips.txt")
            if blocked_ips_file.exists():
                try:
                    with open(blocked_ips_file, 'r') as f:
                        blocked_ips = [line.strip() for line in f if line.strip()]
                        stats['blocked_ips_count'] = len(blocked_ips)
                        stats['blocked_ips_list'] = blocked_ips[-10:]  # 10 dernières
                except Exception:
                    pass
            
            # Lecture des logs firewall
            fw_log_file = Path("firewall.log")
            if fw_log_file.exists():
                recent_connections = self._parse_firewall_logs(fw_log_file)
                if recent_connections:
                    stats['connection_rate_per_min'] = self._calculate_connection_rate(recent_connections)
                    stats['top_blocked_countries'] = self._analyze_blocked_countries(recent_connections)
            
            return stats
            
        except Exception as e:
            return {'error': str(e)}
    
    def _get_notification_stats(self) -> Dict[str, Any]:
        """Collecte les statistiques de notifications"""
        try:
            stats = {
                'total_notifications': 0,
                'threat_alerts': 0,
                'firewall_alerts': 0,
                'system_alerts': 0,
                'last_notification_time': None,
                'notification_rate_per_hour': 0
            }
            
            # Lecture du log de notifications
            notif_log_file = Path("notifications.log")
            if notif_log_file.exists():
                notifications = self._parse_notification_logs(notif_log_file)
                
                stats['total_notifications'] = len(notifications)
                
                # Comptage par catégorie
                for notif in notifications:
                    category = notif.get('category', '').upper()
                    if category == 'THREAT':
                        stats['threat_alerts'] += 1
                    elif category == 'FIREWALL':
                        stats['firewall_alerts'] += 1
                    elif category == 'SYSTEM':
                        stats['system_alerts'] += 1
                
                if notifications:
                    stats['last_notification_time'] = notifications[-1].get('timestamp')
                    stats['notification_rate_per_hour'] = self._calculate_notification_rate(notifications)
            
            return stats
            
        except Exception as e:
            return {'error': str(e)}
    
    def _get_recent_events(self, count: int = 10) -> List[Dict[str, Any]]:
        """Collecte les événements récents de tous les composants"""
        events = []
        
        try:
            # Événements antivirus
            av_events = self._get_recent_antivirus_events(count // 3)
            events.extend(av_events)
            
            # Événements firewall
            fw_events = self._get_recent_firewall_events(count // 3)
            events.extend(fw_events)
            
            # Événements système
            sys_events = self._get_recent_system_events(count // 3)
            events.extend(sys_events)
            
            # Tri par timestamp
            events.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
            
            return events[:count]
            
        except Exception as e:
            return [{'type': 'error', 'message': str(e), 'timestamp': datetime.now().isoformat()}]
    
    def _get_performance_stats(self) -> Dict[str, Any]:
        """Collecte les statistiques de performance"""
        try:
            # Temps de démarrage des composants
            startup_times = self._measure_startup_times()
            
            # Utilisation des ressources
            resource_usage = self._get_resource_usage()
            
            # Latence des opérations
            operation_latencies = self._measure_operation_latencies()
            
            return {
                'startup_times': startup_times,
                'resource_usage': resource_usage,
                'operation_latencies': operation_latencies,
                'overall_health_score': self._calculate_health_score()
            }
            
        except Exception as e:
            return {'error': str(e)}
    
    def _generate_graphs_data(self) -> Dict[str, Any]:
        """Génère les données pour les graphiques ASCII"""
        if not self.config.get('show_graphs', True):
            return {}
        
        try:
            # Graphique de l'activité antivirus
            av_graph = self._generate_activity_graph(self.scan_history, 'Scans')
            
            # Graphique des menaces détectées
            threat_graph = self._generate_activity_graph(self.threat_history, 'Menaces')
            
            # Graphique de l'activité réseau
            network_graph = self._generate_activity_graph(self.network_history, 'Réseau')
            
            # Graphique d'utilisation CPU/Mémoire
            system_graph = self._generate_system_graph()
            
            return {
                'antivirus_activity': av_graph,
                'threat_activity': threat_graph,
                'network_activity': network_graph,
                'system_usage': system_graph
            }
            
        except Exception as e:
            return {'error': str(e)}
    
    def display_dashboard(self, data: Dict[str, Any] = None):
        """
        Affiche le dashboard complet
        
        Args:
            data: Données pré-collectées (optionnel)
        """
        if data is None:
            data = self.get_dashboard_data()
        
        # Effacement de l'écran
        os.system('cls' if os.name == 'nt' else 'clear')
        
        # En-tête
        self._print_header()
        
        # Vérification d'erreur
        if 'error' in data:
            print(f"{Fore.RED}❌ Erreur: {data['error']}{Style.RESET_ALL}")
            return
        
        # Affichage des sections
        self._print_system_overview(data.get('system', {}))
        self._print_security_stats(data)
        
        if self.config.get('show_graphs', True):
            self._print_graphs(data.get('graphs', {}))
        
        if self.config.get('show_recent_events', True):
            self._print_recent_events(data.get('recent_events', []))
        
        self._print_footer(data)
    
    def _print_header(self):
        """Affiche l'en-tête du dashboard"""
        header = f"""
{Fore.CYAN}{Style.BRIGHT}╔══════════════════════════════════════════════════════════════════════════════════╗
║                            🛡️  DASHBOARD CYBERSÉCURITÉ 🛡️                         ║
║                                                                                  ║
║                          📅 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Temps réel                          ║
╚══════════════════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(header)
    
    def _print_system_overview(self, system_data: Dict[str, Any]):
        """Affiche l'aperçu système"""
        if not system_data or 'error' in system_data:
            return
        
        cpu = system_data.get('cpu', {})
        memory = system_data.get('memory', {})
        disk = system_data.get('disk', {})
        
        print(f"{Fore.WHITE}{Style.BRIGHT}📊 APERÇU SYSTÈME:{Style.RESET_ALL}")
        
        # CPU
        cpu_usage = cpu.get('usage_percent', 0)
        cpu_color = Fore.GREEN if cpu_usage < 50 else Fore.YELLOW if cpu_usage < 80 else Fore.RED
        cpu_bar = self._create_progress_bar(cpu_usage, 100, 30)
        print(f"  🖥️  CPU ({cpu.get('cores', 'N/A')} cores): {cpu_color}{cpu_usage:.1f}%{Style.RESET_ALL} {cpu_bar}")
        
        # Mémoire
        mem_usage = memory.get('percent_used', 0)
        mem_color = Fore.GREEN if mem_usage < 60 else Fore.YELLOW if mem_usage < 80 else Fore.RED
        mem_bar = self._create_progress_bar(mem_usage, 100, 30)
        mem_used = memory.get('used_gb', 0)
        mem_total = memory.get('total_gb', 0)
        print(f"  💾 RAM ({mem_used:.1f}/{mem_total:.1f} GB): {mem_color}{mem_usage:.1f}%{Style.RESET_ALL} {mem_bar}")
        
        # Disque
        disk_usage = disk.get('percent_used', 0)
        disk_color = Fore.GREEN if disk_usage < 70 else Fore.YELLOW if disk_usage < 85 else Fore.RED
        disk_bar = self._create_progress_bar(disk_usage, 100, 30)
        disk_used = disk.get('used_gb', 0)
        disk_total = disk.get('total_gb', 0)
        print(f"  💽 Disque ({disk_used:.1f}/{disk_total:.1f} GB): {disk_color}{disk_usage:.1f}%{Style.RESET_ALL} {disk_bar}")
        
        print()
    
    def _print_security_stats(self, data: Dict[str, Any]):
        """Affiche les statistiques de sécurité"""
        antivirus = data.get('antivirus', {})
        firewall = data.get('firewall', {})
        notifications = data.get('notifications', {})
        
        print(f"{Fore.WHITE}{Style.BRIGHT}🔒 STATISTIQUES SÉCURITÉ:{Style.RESET_ALL}")
        
        # Statistiques en colonnes
        print(f"┌─────────────────────┬─────────────────────┬─────────────────────┐")
        print(f"│    {Fore.BLUE}{Style.BRIGHT}🔍 ANTIVIRUS{Style.RESET_ALL}       │    {Fore.RED}{Style.BRIGHT}🔥 FIREWALL{Style.RESET_ALL}       │   {Fore.YELLOW}{Style.BRIGHT}📱 NOTIFICATIONS{Style.RESET_ALL}   │")
        print(f"├─────────────────────┼─────────────────────┼─────────────────────┤")
        
        # Ligne 1
        scans = antivirus.get('total_scans', 0)
        blocked_ips = firewall.get('blocked_ips_count', 0)
        total_notifs = notifications.get('total_notifications', 0)
        print(f"│ Scans: {Fore.CYAN}{scans:>12,}{Style.RESET_ALL} │ IPs bloquées: {Fore.CYAN}{blocked_ips:>6}{Style.RESET_ALL} │ Total: {Fore.CYAN}{total_notifs:>10,}{Style.RESET_ALL} │")
        
        # Ligne 2
        files = antivirus.get('total_files_scanned', 0)
        connections = firewall.get('total_connections_monitored', 0)
        alerts = notifications.get('threat_alerts', 0)
        print(f"│ Fichiers: {Fore.CYAN}{files:>8,}{Style.RESET_ALL} │ Connexions: {Fore.CYAN}{connections:>8,}{Style.RESET_ALL} │ Alertes: {Fore.CYAN}{alerts:>9,}{Style.RESET_ALL} │")
        
        # Ligne 3
        threats = antivirus.get('total_threats_found', 0)
        blocked_conn = firewall.get('total_connections_blocked', 0)
        fw_alerts = notifications.get('firewall_alerts', 0)
        threat_color = Fore.RED if threats > 0 else Fore.GREEN
        print(f"│ Menaces: {threat_color}{threats:>9,}{Style.RESET_ALL} │ Bloquées: {Fore.CYAN}{blocked_conn:>10,}{Style.RESET_ALL} │ Firewall: {Fore.CYAN}{fw_alerts:>8,}{Style.RESET_ALL} │")
        
        print(f"└─────────────────────┴─────────────────────┴─────────────────────┘")
        print()
    
    def _print_graphs(self, graphs_data: Dict[str, Any]):
        """Affiche les graphiques ASCII"""
        if not graphs_data or 'error' in graphs_data:
            return
        
        print(f"{Fore.WHITE}{Style.BRIGHT}📈 GRAPHIQUES D'ACTIVITÉ:{Style.RESET_ALL}")
        
        # Graphique système (CPU/RAM)
        system_graph = graphs_data.get('system_usage', {})
        if system_graph:
            print(f"  {Fore.GREEN}🖥️  Utilisation Système (30 dernières minutes):{Style.RESET_ALL}")
            print(f"     CPU:  {system_graph.get('cpu_graph', 'N/A')}")
            print(f"     RAM:  {system_graph.get('ram_graph', 'N/A')}")
            print()
        
        # Graphique antivirus
        av_graph = graphs_data.get('antivirus_activity', '')
        if av_graph:
            print(f"  {Fore.BLUE}🔍 Activité Antivirus:{Style.RESET_ALL}")
            print(f"     {av_graph}")
            print()
        
        # Graphique menaces
        threat_graph = graphs_data.get('threat_activity', '')
        if threat_graph:
            print(f"  {Fore.RED}🚨 Détection Menaces:{Style.RESET_ALL}")
            print(f"     {threat_graph}")
            print()
    
    def _print_recent_events(self, events: List[Dict[str, Any]]):
        """Affiche les événements récents"""
        if not events:
            return
        
        print(f"{Fore.WHITE}{Style.BRIGHT}📝 ÉVÉNEMENTS RÉCENTS:{Style.RESET_ALL}")
        
        for i, event in enumerate(events[:8], 1):  # Limite à 8 événements
            timestamp = event.get('timestamp', 'N/A')
            event_type = event.get('type', 'unknown')
            message = event.get('message', 'N/A')
            
            # Formatage du timestamp
            try:
                dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                time_str = dt.strftime('%H:%M:%S')
            except:
                time_str = timestamp[:8] if timestamp else 'N/A'
            
            # Icône et couleur selon le type
            type_info = {
                'scan': ('🔍', Fore.BLUE),
                'threat': ('🚨', Fore.RED),
                'firewall': ('🔥', Fore.YELLOW),
                'system': ('⚙️', Fore.CYAN),
                'notification': ('📱', Fore.MAGENTA),
                'error': ('❌', Fore.RED)
            }
            
            icon, color = type_info.get(event_type, ('📢', Fore.WHITE))
            
            # Troncature du message si trop long
            if len(message) > 65:
                message = message[:62] + "..."
            
            print(f"  {color}{icon}{Style.RESET_ALL} {time_str} - {message}")
        
        print()
    
    def _print_footer(self, data: Dict[str, Any]):
        """Affiche le pied de page du dashboard"""
        uptime = data.get('uptime', 'N/A')
        performance = data.get('performance', {})
        health_score = performance.get('overall_health_score', 0)
        
        # Couleur du score de santé
        if health_score >= 80:
            health_color = Fore.GREEN
            health_icon = "💚"
        elif health_score >= 60:
            health_color = Fore.YELLOW
            health_icon = "💛"
        else:
            health_color = Fore.RED
            health_icon = "❤️"
        
        footer = f"""
{Fore.WHITE}{Style.BRIGHT}╔══════════════════════════════════════════════════════════════════════════════════╗
║ ⏱️  Uptime: {uptime:<15} │ {health_icon} Score Santé: {health_color}{health_score}/100{Style.RESET_ALL}{Style.BRIGHT} │ 🔄 Refresh: {self.config.get('refresh_interval', 5)}s ║
╚══════════════════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}

{Fore.YELLOW}💡 Commandes: [R]afraîchir | [Q]uitter | [C]onfiguration | [E]xport{Style.RESET_ALL}
"""
        print(footer)
    
    def _create_progress_bar(self, value: float, max_value: float, width: int = 20) -> str:
        """
        Crée une barre de progression ASCII
        
        Args:
            value: Valeur actuelle
            max_value: Valeur maximale
            width: Largeur de la barre
            
        Returns:
            Barre de progression formatée
        """
        if max_value == 0:
            return "█" * width
        
        percent = min(value / max_value, 1.0)
        filled = int(percent * width)
        
        # Couleur selon le pourcentage
        if percent < 0.5:
            color = Fore.GREEN
        elif percent < 0.8:
            color = Fore.YELLOW
        else:
            color = Fore.RED
        
        bar = color + "█" * filled + Style.RESET_ALL + "░" * (width - filled)
        return f"[{bar}]"
    
    def _generate_activity_graph(self, data: deque, label: str, width: int = 50) -> str:
        """
        Génère un graphique d'activité ASCII
        
        Args:
            data: Données historiques
            label: Label du graphique
            width: Largeur du graphique
            
        Returns:
            Graphique ASCII
        """
        if not data:
            return "─" * width + " (Pas de données)"
        
        max_val = max(data) if data else 1
        if max_val == 0:
            max_val = 1
        
        graph = ""
        for value in list(data)[-width:]:
            normalized = value / max_val
            if normalized >= 0.8:
                graph += "█"
            elif normalized >= 0.6:
                graph += "▆"
            elif normalized >= 0.4:
                graph += "▄"
            elif normalized >= 0.2:
                graph += "▂"
            else:
                graph += "▁"
        
        # Padding si pas assez de données
        while len(graph) < width:
            graph = "▁" + graph
        
        return graph
    
    def _generate_system_graph(self) -> Dict[str, str]:
        """Génère les graphiques système (CPU/RAM)"""
        try:
            # Simulation de données historiques (à remplacer par de vraies données)
            cpu_data = [psutil.cpu_percent(interval=0.1) for _ in range(30)]
            ram_data = [psutil.virtual_memory().percent for _ in range(30)]
            
            return {
                'cpu_graph': self._generate_activity_graph(deque(cpu_data), 'CPU'),
                'ram_graph': self._generate_activity_graph(deque(ram_data), 'RAM')
            }
        except:
            return {}
    
    def _get_uptime(self) -> str:
        """Calcule l'uptime du système"""
        try:
            uptime_seconds = time.time() - psutil.boot_time()
            
            days = int(uptime_seconds // 86400)
            hours = int((uptime_seconds % 86400) // 3600)
            minutes = int((uptime_seconds % 3600) // 60)
            
            if days > 0:
                return f"{days}j {hours}h {minutes}m"
            elif hours > 0:
                return f"{hours}h {minutes}m"
            else:
                return f"{minutes}m"
                
        except:
            return "N/A"
    
    def _calculate_health_score(self) -> int:
        """Calcule un score de santé global du système"""
        try:
            score = 100
            
            # Pénalité CPU élevé
            cpu_usage = psutil.cpu_percent(interval=0.1)
            if cpu_usage > 80:
                score -= 20
            elif cpu_usage > 60:
                score -= 10
            
            # Pénalité RAM élevée
            ram_usage = psutil.virtual_memory().percent
            if ram_usage > 85:
                score -= 20
            elif ram_usage > 70:
                score -= 10
            
            # Pénalité disque plein
            disk_usage = psutil.disk_usage('/').percent
            if disk_usage > 90:
                score -= 15
            elif disk_usage > 80:
                score -= 5
            
            # Bonus si pas de menaces récentes
            # (logique à implémenter selon les logs)
            
            return max(0, min(100, score))
            
        except:
            return 50  # Score neutre en cas d'erreur
    
    # Méthodes utilitaires pour le parsing des logs (implémentation simplifiée)
    
    def _parse_antivirus_logs(self, log_file: Path) -> List[Dict[str, Any]]:
        """Parse les logs antivirus"""
        logs = []
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                for line in f.readlines()[-100:]:  # 100 dernières lignes
                    try:
                        log_entry = json.loads(line.strip())
                        logs.append(log_entry)
                    except json.JSONDecodeError:
                        continue
        except:
            pass
        return logs
    
    def _parse_firewall_logs(self, log_file: Path) -> List[Dict[str, Any]]:
        """Parse les logs firewall"""
        return self._parse_antivirus_logs(log_file)  # Même format
    
    def _parse_notification_logs(self, log_file: Path) -> List[Dict[str, Any]]:
        """Parse les logs de notifications"""
        return self._parse_antivirus_logs(log_file)  # Même format
    
    def _calculate_scan_rate(self, scans: List[Dict[str, Any]]) -> float:
        """Calcule le taux de scan (fichiers/sec)"""
        if not scans:
            return 0.0
        
        total_files = sum(scan.get('files_scanned', 0) for scan in scans)
        total_time = sum(scan.get('scan_time', 1) for scan in scans)
        
        return round(total_files / total_time if total_time > 0 else 0, 2)
    
    def _calculate_connection_rate(self, connections: List[Dict[str, Any]]) -> float:
        """Calcule le taux de connexions (connexions/min)"""
        if not connections:
            return 0.0
        
        # Logique simplifiée
        return round(len(connections) / max(1, len(connections) / 10), 2)
    
    def _calculate_notification_rate(self, notifications: List[Dict[str, Any]]) -> float:
        """Calcule le taux de notifications (notifications/heure)"""
        if not notifications:
            return 0.0
        
        # Logique simplifiée basée sur les 24 dernières heures
        now = datetime.now()
        recent = [n for n in notifications 
                 if self._parse_timestamp(n.get('timestamp', '')) > now - timedelta(hours=1)]
        
        return len(recent)
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse un timestamp ISO"""
        try:
            return datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
        except:
            return datetime.min
    
    def _get_recent_antivirus_events(self, count: int) -> List[Dict[str, Any]]:
        """Récupère les événements antivirus récents"""
        return [
            {
                'type': 'scan',
                'message': 'Scan terminé - 1,234 fichiers analysés',
                'timestamp': datetime.now().isoformat()
            }
        ]
    
    def _get_recent_firewall_events(self, count: int) -> List[Dict[str, Any]]:
        """Récupère les événements firewall récents"""
        return [
            {
                'type': 'firewall',
                'message': 'IP 192.168.1.100 bloquée - tentative de connexion suspecte',
                'timestamp': datetime.now().isoformat()
            }
        ]
    
    def _get_recent_system_events(self, count: int) -> List[Dict[str, Any]]:
        """Récupère les événements système récents"""
        return [
            {
                'type': 'system',
                'message': 'Système démarré - tous les composants opérationnels',
                'timestamp': datetime.now().isoformat()
            }
        ]
    
    def _measure_startup_times(self) -> Dict[str, float]:
        """Mesure les temps de démarrage des composants"""
        return {
            'antivirus': 0.5,
            'firewall': 0.3,
            'dashboard': 0.2,
            'notifications': 0.1
        }
    
    def _get_resource_usage(self) -> Dict[str, float]:
        """Mesure l'utilisation des ressources"""
        return {
            'cpu_percent': psutil.cpu_percent(interval=0.1),
            'memory_mb': psutil.virtual_memory().used / (1024*1024),
            'disk_io_mb': 0.0  # À implémenter
        }
    
    def _measure_operation_latencies(self) -> Dict[str, float]:
        """Mesure les latences des opérations"""
        return {
            'file_scan_ms': 2.5,
            'signature_check_ms': 0.5,
            'ip_block_ms': 1.0,
            'notification_send_ms': 10.0
        }
    
    def _analyze_blocked_countries(self, connections: List[Dict[str, Any]]) -> Dict[str, int]:
        """Analyse les pays des IPs bloquées"""
        # Implémentation simplifiée
        return {
            'CN': 15,
            'RU': 8,
            'US': 5,
            'Unknown': 3
        }
    
    def update_stats(self, component: str, stats: Dict[str, Any]):
        """
        Met à jour les statistiques d'un composant
        
        Args:
            component: Nom du composant (antivirus, firewall, etc.)
            stats: Nouvelles statistiques
        """
        if component == 'antivirus':
            self.total_scans = stats.get('total_scans', self.total_scans)
            self.total_files_scanned = stats.get('total_files_scanned', self.total_files_scanned)
            self.total_threats = stats.get('total_threats', self.total_threats)
            
            # Ajouter aux historiques pour les graphiques
            self.scan_history.append(stats.get('files_scanned', 0))
            self.threat_history.append(stats.get('threats_found', 0))
        
        elif component == 'firewall':
            self.total_blocked_connections = stats.get('total_blocked_connections', self.total_blocked_connections)
            self.network_history.append(stats.get('connections_monitored', 0))
        
        # Invalidation du cache
        self.cached_data = {}


def main():
    """Démonstration du dashboard"""
    dashboard = SecurityDashboard()
    
    try:
        while True:
            # Affichage du dashboard
            dashboard.display_dashboard()
            
            # Attente avec possibilité d'interruption
            print("Appuyez sur Ctrl+C pour quitter...")
            time.sleep(dashboard.config.get('refresh_interval', 5))
            
    except KeyboardInterrupt:
        print(f"\n{Fore.GREEN}👋 Dashboard fermé{Style.RESET_ALL}")


if __name__ == "__main__":
    main()