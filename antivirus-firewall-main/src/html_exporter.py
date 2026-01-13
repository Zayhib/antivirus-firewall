"""
Export HTML des logs avec graphiques interactifs
Génère des rapports HTML avec visualisations et statistiques détaillées

Ce module exporte les logs de sécurité vers des rapports HTML professionnels
avec des graphiques interactifs, des tableaux de données et des analyses.
"""

import json
import os
import base64
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from collections import defaultdict, Counter


class HTMLExporter:
    """
    Exportateur HTML pour les logs de sécurité
    
    Génère des rapports HTML complets avec:
    - Graphiques Chart.js intégrés
    - Tableaux de données interactifs
    - Statistiques détaillées
    - Design responsive
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialise l'exportateur HTML
        
        Args:
            config: Configuration de l'export
        """
        self.config = config or {
            'html_dir': 'exports',
            'include_charts': True,
            'include_tables': True,
            'include_statistics': True,
            'theme': 'dark',  # dark ou light
            'max_logs_per_report': 10000,
            'chart_animation': True
        }
        
        # Création du répertoire d'export
        self.output_dir = Path(self.config['html_dir'])
        self.output_dir.mkdir(exist_ok=True)
        
        # Templates et styles
        self.css_style = self._generate_css()
        self.js_scripts = self._generate_js()
    
    def export_logs_to_html(self, 
                           output_filename: str = None,
                           log_files: List[str] = None,
                           date_range: Tuple[datetime, datetime] = None) -> str:
        """
        Exporte les logs vers un fichier HTML
        
        Args:
            output_filename: Nom du fichier de sortie
            log_files: Liste des fichiers de log à traiter
            date_range: Plage de dates (début, fin)
            
        Returns:
            Chemin du fichier HTML généré
        """
        if output_filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_filename = f"security_report_{timestamp}.html"
        
        output_path = self.output_dir / output_filename
        
        try:
            # Collecte des données
            log_data = self._collect_log_data(log_files, date_range)
            
            # Analyse des données
            analysis = self._analyze_log_data(log_data)
            
            # Génération du HTML
            html_content = self._generate_html_report(log_data, analysis)
            
            # Écriture du fichier
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            return str(output_path)
            
        except Exception as e:
            raise Exception(f"Erreur lors de l'export HTML: {e}")
    
    def _collect_log_data(self, 
                         log_files: List[str] = None,
                         date_range: Tuple[datetime, datetime] = None) -> Dict[str, List[Dict[str, Any]]]:
        """
        Collecte les données des fichiers de log
        
        Args:
            log_files: Fichiers de log à traiter
            date_range: Plage de dates
            
        Returns:
            Dictionnaire organisé par type de log
        """
        if log_files is None:
            log_files = [
                'security.log',
                'antivirus.log',
                'firewall.log',
                'notifications.log'
            ]
        
        log_data = {
            'antivirus': [],
            'firewall': [],
            'notifications': [],
            'system': [],
            'errors': []
        }
        
        for log_file in log_files:
            if not os.path.exists(log_file):
                continue
            
            try:
                with open(log_file, 'r', encoding='utf-8') as f:
                    for line_num, line in enumerate(f, 1):
                        if line_num > self.config.get('max_logs_per_report', 10000):
                            break
                        
                        try:
                            log_entry = json.loads(line.strip())
                            
                            # Filtrage par date si spécifié
                            if date_range:
                                log_date = self._parse_timestamp(log_entry.get('timestamp', ''))
                                if not (date_range[0] <= log_date <= date_range[1]):
                                    continue
                            
                            # Classification du log
                            log_category = self._classify_log_entry(log_entry, log_file)
                            log_data[log_category].append(log_entry)
                            
                        except json.JSONDecodeError:
                            # Log en format texte brut
                            log_data['errors'].append({
                                'timestamp': datetime.now().isoformat(),
                                'message': line.strip(),
                                'source': log_file,
                                'line_number': line_num
                            })
                            
            except Exception as e:
                log_data['errors'].append({
                    'timestamp': datetime.now().isoformat(),
                    'message': f"Erreur lecture {log_file}: {e}",
                    'source': 'system'
                })
        
        return log_data
    
    def _classify_log_entry(self, log_entry: Dict[str, Any], source_file: str) -> str:
        """
        Classifie une entrée de log selon son contenu
        
        Args:
            log_entry: Entrée de log
            source_file: Fichier source
            
        Returns:
            Catégorie du log
        """
        # Classification par nom de fichier
        if 'antivirus' in source_file.lower():
            return 'antivirus'
        elif 'firewall' in source_file.lower():
            return 'firewall'
        elif 'notification' in source_file.lower():
            return 'notifications'
        
        # Classification par contenu
        message = log_entry.get('message', '').lower()
        level = log_entry.get('levelname', '').upper()
        
        # Mots-clés antivirus
        av_keywords = ['scan', 'virus', 'malware', 'threat', 'quarantine', 'eicar']
        if any(keyword in message for keyword in av_keywords):
            return 'antivirus'
        
        # Mots-clés firewall
        fw_keywords = ['block', 'connection', 'ip', 'firewall', 'network']
        if any(keyword in message for keyword in fw_keywords):
            return 'firewall'
        
        # Mots-clés notifications
        notif_keywords = ['notification', 'alert', 'notify']
        if any(keyword in message for keyword in notif_keywords):
            return 'notifications'
        
        # Classification par niveau
        if level in ['ERROR', 'CRITICAL']:
            return 'errors'
        
        return 'system'
    
    def _analyze_log_data(self, log_data: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
        """
        Analyse les données de log pour générer des statistiques
        
        Args:
            log_data: Données de log organisées
            
        Returns:
            Dictionnaire avec analyses et statistiques
        """
        analysis = {
            'summary': {},
            'timeline': {},
            'top_events': {},
            'security_metrics': {},
            'performance_metrics': {},
            'charts_data': {}
        }
        
        # Résumé général
        analysis['summary'] = {
            'total_events': sum(len(logs) for logs in log_data.values()),
            'antivirus_events': len(log_data['antivirus']),
            'firewall_events': len(log_data['firewall']),
            'notification_events': len(log_data['notifications']),
            'system_events': len(log_data['system']),
            'error_events': len(log_data['errors']),
            'analysis_date': datetime.now().isoformat(),
            'period_start': self._get_earliest_timestamp(log_data),
            'period_end': self._get_latest_timestamp(log_data)
        }
        
        # Analyse temporelle
        analysis['timeline'] = self._analyze_timeline(log_data)
        
        # Top événements
        analysis['top_events'] = self._analyze_top_events(log_data)
        
        # Métriques de sécurité
        analysis['security_metrics'] = self._analyze_security_metrics(log_data)
        
        # Métriques de performance
        analysis['performance_metrics'] = self._analyze_performance_metrics(log_data)
        
        # Données pour graphiques
        analysis['charts_data'] = self._prepare_charts_data(log_data, analysis)
        
        return analysis
    
    def _analyze_timeline(self, log_data: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
        """Analyse la chronologie des événements"""
        timeline = {
            'hourly_distribution': defaultdict(int),
            'daily_distribution': defaultdict(int),
            'peak_hours': [],
            'quiet_periods': []
        }
        
        all_logs = []
        for logs in log_data.values():
            all_logs.extend(logs)
        
        for log in all_logs:
            timestamp = self._parse_timestamp(log.get('timestamp', ''))
            
            # Distribution horaire
            hour_key = timestamp.strftime('%H:00')
            timeline['hourly_distribution'][hour_key] += 1
            
            # Distribution journalière
            day_key = timestamp.strftime('%Y-%m-%d')
            timeline['daily_distribution'][day_key] += 1
        
        # Détection des pics et creux
        hourly_counts = list(timeline['hourly_distribution'].values())
        if hourly_counts:
            avg_hourly = sum(hourly_counts) / len(hourly_counts)
            
            for hour, count in timeline['hourly_distribution'].items():
                if count > avg_hourly * 1.5:
                    timeline['peak_hours'].append((hour, count))
                elif count < avg_hourly * 0.5:
                    timeline['quiet_periods'].append((hour, count))
        
        return dict(timeline)
    
    def _analyze_top_events(self, log_data: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
        """Analyse les événements les plus fréquents"""
        top_events = {
            'most_common_messages': [],
            'most_active_components': [],
            'error_frequency': [],
            'threat_types': []
        }
        
        # Messages les plus fréquents
        message_counter = Counter()
        component_counter = Counter()
        error_counter = Counter()
        threat_counter = Counter()
        
        for category, logs in log_data.items():
            for log in logs:
                message = log.get('message', 'Unknown')
                component = log.get('name', category)
                level = log.get('levelname', 'INFO')
                
                # Truncate long messages
                short_message = message[:100] + '...' if len(message) > 100 else message
                message_counter[short_message] += 1
                component_counter[component] += 1
                
                if level in ['ERROR', 'CRITICAL']:
                    error_counter[message[:50]] += 1
                
                # Analyse des menaces (antivirus)
                if category == 'antivirus' and 'threat' in message.lower():
                    # Extraction du type de menace (simplifié)
                    if 'eicar' in message.lower():
                        threat_counter['EICAR Test'] += 1
                    elif 'trojan' in message.lower():
                        threat_counter['Trojan'] += 1
                    elif 'virus' in message.lower():
                        threat_counter['Virus'] += 1
                    else:
                        threat_counter['Unknown Malware'] += 1
        
        # Top 10 de chaque catégorie
        top_events['most_common_messages'] = message_counter.most_common(10)
        top_events['most_active_components'] = component_counter.most_common(10)
        top_events['error_frequency'] = error_counter.most_common(10)
        top_events['threat_types'] = threat_counter.most_common(10)
        
        return top_events
    
    def _analyze_security_metrics(self, log_data: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
        """Calcule les métriques de sécurité"""
        metrics = {
            'threat_detection_rate': 0,
            'false_positive_rate': 0,
            'response_time_avg': 0,
            'blocked_ips_count': 0,
            'quarantined_files': 0,
            'critical_events': 0,
            'security_score': 0
        }
        
        # Comptage des menaces détectées
        threats_detected = 0
        for log in log_data['antivirus']:
            if any(keyword in log.get('message', '').lower() 
                   for keyword in ['threat', 'virus', 'malware', 'eicar']):
                threats_detected += 1
        
        # Comptage des IPs bloquées
        blocked_ips = set()
        for log in log_data['firewall']:
            message = log.get('message', '')
            if 'block' in message.lower():
                # Extraction IP (regex simplifié)
                import re
                ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
                ips = re.findall(ip_pattern, message)
                blocked_ips.update(ips)
        
        # Événements critiques
        critical_events = len([log for logs in log_data.values() for log in logs
                              if log.get('levelname') == 'CRITICAL'])
        
        # Calcul des métriques
        total_scans = len(log_data['antivirus'])
        metrics['threat_detection_rate'] = (threats_detected / max(total_scans, 1)) * 100
        metrics['blocked_ips_count'] = len(blocked_ips)
        metrics['critical_events'] = critical_events
        
        # Score de sécurité simplifié (0-100)
        base_score = 80
        if threats_detected > 0:
            base_score -= min(threats_detected * 5, 30)  # -5 par menace, max -30
        if critical_events > 0:
            base_score -= min(critical_events * 10, 40)  # -10 par événement critique
        
        metrics['security_score'] = max(0, min(100, base_score))
        
        return metrics
    
    def _analyze_performance_metrics(self, log_data: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
        """Calcule les métriques de performance"""
        metrics = {
            'avg_scan_time': 0,
            'files_per_second': 0,
            'memory_usage_mb': 0,
            'cpu_usage_percent': 0,
            'response_times': [],
            'throughput_metrics': {}
        }
        
        # Analyse des temps de scan (antivirus)
        scan_times = []
        files_scanned = 0
        
        for log in log_data['antivirus']:
            message = log.get('message', '')
            
            # Extraction des métriques de performance depuis les messages
            if 'scan completed' in message.lower():
                # Pattern : "Scan completed in 2.5s, 1234 files"
                import re
                time_match = re.search(r'(\d+\.?\d*)\s*s', message)
                files_match = re.search(r'(\d+)\s*file', message)
                
                if time_match:
                    scan_times.append(float(time_match.group(1)))
                
                if files_match:
                    files_scanned += int(files_match.group(1))
        
        # Calculs moyens
        if scan_times:
            metrics['avg_scan_time'] = round(sum(scan_times) / len(scan_times), 2)
            total_time = sum(scan_times)
            if total_time > 0:
                metrics['files_per_second'] = round(files_scanned / total_time, 2)
        
        return metrics
    
    def _prepare_charts_data(self, log_data: Dict[str, List[Dict[str, Any]]], 
                           analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Prépare les données pour les graphiques Chart.js"""
        charts = {}
        
        # Graphique en camembert : distribution des événements
        charts['events_distribution'] = {
            'type': 'pie',
            'labels': ['Antivirus', 'Firewall', 'Notifications', 'Système', 'Erreurs'],
            'data': [
                len(log_data['antivirus']),
                len(log_data['firewall']),
                len(log_data['notifications']),
                len(log_data['system']),
                len(log_data['errors'])
            ],
            'colors': ['#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#FF9F40']
        }
        
        # Graphique linéaire : chronologie des événements
        timeline = analysis['timeline']['hourly_distribution']
        charts['timeline'] = {
            'type': 'line',
            'labels': sorted(timeline.keys()),
            'data': [timeline[hour] for hour in sorted(timeline.keys())],
            'color': '#36A2EB'
        }
        
        # Graphique en barres : top événements
        top_messages = analysis['top_events']['most_common_messages'][:10]
        charts['top_events'] = {
            'type': 'bar',
            'labels': [msg[:30] + '...' if len(msg) > 30 else msg for msg, _ in top_messages],
            'data': [count for _, count in top_messages],
            'color': '#FF6384'
        }
        
        # Graphique en aires : métriques de sécurité
        security_metrics = analysis['security_metrics']
        charts['security_metrics'] = {
            'type': 'radar',
            'labels': ['Détection', 'IPs Bloquées', 'Score Sécurité', 'Réactivité'],
            'data': [
                min(security_metrics['threat_detection_rate'], 100),
                min(security_metrics['blocked_ips_count'], 100),
                security_metrics['security_score'],
                80  # Score de réactivité fictif
            ]
        }
        
        return charts
    
    def _generate_html_report(self, log_data: Dict[str, List[Dict[str, Any]]], 
                            analysis: Dict[str, Any]) -> str:
        """Génère le rapport HTML complet"""
        
        # En-tête HTML
        html_content = self._get_html_header(analysis['summary'])
        
        # Section résumé
        html_content += self._generate_summary_section(analysis['summary'])
        
        # Section graphiques
        if self.config.get('include_charts', True):
            html_content += self._generate_charts_section(analysis['charts_data'])
        
        # Section statistiques
        if self.config.get('include_statistics', True):
            html_content += self._generate_statistics_section(analysis)
        
        # Section tableaux de données
        if self.config.get('include_tables', True):
            html_content += self._generate_tables_section(log_data)
        
        # Section événements récents
        html_content += self._generate_events_section(log_data)
        
        # Pied de page
        html_content += self._get_html_footer()
        
        return html_content
    
    def _get_html_header(self, summary: Dict[str, Any]) -> str:
        """Génère l'en-tête HTML"""
        import html
        
        title = f"Rapport Cybersécurité - {summary.get('analysis_date', 'N/A')}"
        
        return f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{html.escape(title)}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <style>
        {self.css_style}
    </style>
</head>
<body>
    <div class="container">
        <header class="report-header">
            <h1><i class="fas fa-shield-alt"></i> Rapport de Cybersécurité</h1>
            <div class="header-info">
                <span><i class="fas fa-calendar"></i> {summary.get('analysis_date', 'N/A')[:19]}</span>
                <span><i class="fas fa-chart-line"></i> {summary.get('total_events', 0):,} événements analysés</span>
            </div>
        </header>
"""
    
    def _generate_summary_section(self, summary: Dict[str, Any]) -> str:
        """Génère la section résumé"""
        return f"""
        <section class="summary-section">
            <h2><i class="fas fa-info-circle"></i> Résumé Exécutif</h2>
            <div class="summary-grid">
                <div class="summary-card antivirus">
                    <div class="card-icon"><i class="fas fa-virus"></i></div>
                    <div class="card-content">
                        <h3>Antivirus</h3>
                        <div class="card-value">{summary.get('antivirus_events', 0):,}</div>
                        <div class="card-label">Événements</div>
                    </div>
                </div>
                
                <div class="summary-card firewall">
                    <div class="card-icon"><i class="fas fa-fire"></i></div>
                    <div class="card-content">
                        <h3>Firewall</h3>
                        <div class="card-value">{summary.get('firewall_events', 0):,}</div>
                        <div class="card-label">Événements</div>
                    </div>
                </div>
                
                <div class="summary-card notifications">
                    <div class="card-icon"><i class="fas fa-bell"></i></div>
                    <div class="card-content">
                        <h3>Notifications</h3>
                        <div class="card-value">{summary.get('notification_events', 0):,}</div>
                        <div class="card-label">Alertes</div>
                    </div>
                </div>
                
                <div class="summary-card errors">
                    <div class="card-icon"><i class="fas fa-exclamation-triangle"></i></div>
                    <div class="card-content">
                        <h3>Erreurs</h3>
                        <div class="card-value">{summary.get('error_events', 0):,}</div>
                        <div class="card-label">Problèmes</div>
                    </div>
                </div>
            </div>
        </section>
"""
    
    def _generate_charts_section(self, charts_data: Dict[str, Any]) -> str:
        """Génère la section graphiques"""
        html = """
        <section class="charts-section">
            <h2><i class="fas fa-chart-bar"></i> Analyses Graphiques</h2>
            <div class="charts-grid">
"""
        
        # Graphique en camembert
        if 'events_distribution' in charts_data:
            html += f"""
                <div class="chart-container">
                    <h3>Distribution des Événements</h3>
                    <canvas id="pieChart"></canvas>
                </div>
"""
        
        # Graphique chronologique
        if 'timeline' in charts_data:
            html += f"""
                <div class="chart-container">
                    <h3>Chronologie des Événements</h3>
                    <canvas id="timelineChart"></canvas>
                </div>
"""
        
        # Graphique des top événements
        if 'top_events' in charts_data:
            html += f"""
                <div class="chart-container">
                    <h3>Événements les Plus Fréquents</h3>
                    <canvas id="topEventsChart"></canvas>
                </div>
"""
        
        # Graphique radar des métriques
        if 'security_metrics' in charts_data:
            html += f"""
                <div class="chart-container">
                    <h3>Métriques de Sécurité</h3>
                    <canvas id="securityChart"></canvas>
                </div>
"""
        
        html += """
            </div>
        </section>
"""
        
        return html
    
    def _generate_statistics_section(self, analysis: Dict[str, Any]) -> str:
        """Génère la section statistiques"""
        import html
        
        security_metrics = analysis.get('security_metrics', {})
        performance_metrics = analysis.get('performance_metrics', {})
        top_events = analysis.get('top_events', {})
        
        html_content = f"""
        <section class="statistics-section">
            <h2><i class="fas fa-calculator"></i> Statistiques Détaillées</h2>
            
            <div class="stats-grid">
                <div class="stats-group">
                    <h3><i class="fas fa-shield-alt"></i> Sécurité</h3>
                    <ul>
                        <li>Taux de détection: <strong>{security_metrics.get('threat_detection_rate', 0):.1f}%</strong></li>
                        <li>IPs bloquées: <strong>{security_metrics.get('blocked_ips_count', 0)}</strong></li>
                        <li>Événements critiques: <strong>{security_metrics.get('critical_events', 0)}</strong></li>
                        <li>Score de sécurité: <strong>{security_metrics.get('security_score', 0)}/100</strong></li>
                    </ul>
                </div>
                
                <div class="stats-group">
                    <h3><i class="fas fa-tachometer-alt"></i> Performance</h3>
                    <ul>
                        <li>Temps scan moyen: <strong>{performance_metrics.get('avg_scan_time', 0):.2f}s</strong></li>
                        <li>Fichiers/seconde: <strong>{performance_metrics.get('files_per_second', 0):.1f}</strong></li>
                        <li>Utilisation mémoire: <strong>{performance_metrics.get('memory_usage_mb', 0):.1f} MB</strong></li>
                        <li>Utilisation CPU: <strong>{performance_metrics.get('cpu_usage_percent', 0):.1f}%</strong></li>
                    </ul>
                </div>
                
                <div class="stats-group">
                    <h3><i class="fas fa-list-ol"></i> Top Événements</h3>
                    <ul>
"""
        
        # Top 5 des messages les plus fréquents
        for msg, count in top_events.get('most_common_messages', [])[:5]:
            short_msg = msg[:40] + '...' if len(msg) > 40 else msg
            html_content += f"<li>{html.escape(short_msg)}: <strong>{count}</strong></li>\n"
        
        html_content += """
                    </ul>
                </div>
            </div>
        </section>
"""
        
        return html_content
    
    def _generate_tables_section(self, log_data: Dict[str, List[Dict[str, Any]]]) -> str:
        """Génère la section tableaux de données"""
        import html
        
        html_content = """
        <section class="tables-section">
            <h2><i class="fas fa-table"></i> Détail des Événements</h2>
"""
        
        # Tableau pour chaque catégorie
        for category, logs in log_data.items():
            if not logs:
                continue
            
            category_icons = {
                'antivirus': 'fas fa-virus',
                'firewall': 'fas fa-fire',
                'notifications': 'fas fa-bell',
                'system': 'fas fa-cog',
                'errors': 'fas fa-exclamation-triangle'
            }
            
            icon = category_icons.get(category, 'fas fa-file-alt')
            
            html_content += f"""
            <div class="table-container">
                <h3><i class="{icon}"></i> {category.title()} ({len(logs)} événements)</h3>
                <div class="table-wrapper">
                    <table class="events-table">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th>Niveau</th>
                                <th>Message</th>
                                <th>Source</th>
                            </tr>
                        </thead>
                        <tbody>
"""
            
            # Affichage des 50 événements les plus récents
            recent_logs = sorted(logs, key=lambda x: x.get('timestamp', ''), reverse=True)[:50]
            
            for log in recent_logs:
                timestamp = log.get('timestamp', 'N/A')
                level = log.get('levelname', 'INFO')
                message = log.get('message', 'N/A')
                source = log.get('name', category)
                
                # Formatage du timestamp
                try:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    formatted_time = dt.strftime('%H:%M:%S')
                except:
                    formatted_time = timestamp[:8] if timestamp else 'N/A'
                
                # Classe CSS selon le niveau
                level_class = {
                    'DEBUG': 'level-debug',
                    'INFO': 'level-info',
                    'WARNING': 'level-warning',
                    'ERROR': 'level-error',
                    'CRITICAL': 'level-critical'
                }.get(level, 'level-info')
                
                # Troncature du message
                short_message = message[:100] + '...' if len(message) > 100 else message
                
                html_content += f"""
                            <tr>
                                <td>{html.escape(formatted_time)}</td>
                                <td><span class="level-badge {level_class}">{html.escape(level)}</span></td>
                                <td title="{html.escape(message)}">{html.escape(short_message)}</td>
                                <td>{html.escape(source)}</td>
                            </tr>
"""
            
            html_content += """
                        </tbody>
                    </table>
                </div>
            </div>
"""
        
        html_content += """
        </section>
"""
        
        return html_content
    
    def _generate_events_section(self, log_data: Dict[str, List[Dict[str, Any]]]) -> str:
        """Génère la section événements récents"""
        import html
        
        # Collecte de tous les événements
        all_events = []
        for category, logs in log_data.items():
            for log in logs:
                log['category'] = category
                all_events.append(log)
        
        # Tri par timestamp (plus récents d'abord)
        all_events.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        
        html_content = """
        <section class="events-section">
            <h2><i class="fas fa-clock"></i> Événements Récents</h2>
            <div class="events-timeline">
"""
        
        # Affichage des 20 événements les plus récents
        for event in all_events[:20]:
            timestamp = event.get('timestamp', 'N/A')
            category = event.get('category', 'unknown')
            message = event.get('message', 'N/A')
            level = event.get('levelname', 'INFO')
            
            # Formatage du timestamp
            try:
                dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                formatted_time = dt.strftime('%H:%M:%S')
                formatted_date = dt.strftime('%Y-%m-%d')
            except:
                formatted_time = timestamp[:8] if timestamp else 'N/A'
                formatted_date = timestamp[:10] if timestamp else 'N/A'
            
            # Icône selon la catégorie
            category_icons = {
                'antivirus': 'fas fa-virus',
                'firewall': 'fas fa-fire',
                'notifications': 'fas fa-bell',
                'system': 'fas fa-cog',
                'errors': 'fas fa-exclamation-triangle'
            }
            
            icon = category_icons.get(category, 'fas fa-file-alt')
            
            # Classe CSS selon le niveau
            level_class = {
                'DEBUG': 'timeline-debug',
                'INFO': 'timeline-info',
                'WARNING': 'timeline-warning',
                'ERROR': 'timeline-error',
                'CRITICAL': 'timeline-critical'
            }.get(level, 'timeline-info')
            
            html_content += f"""
                <div class="timeline-event {level_class}">
                    <div class="timeline-icon">
                        <i class="{icon}"></i>
                    </div>
                    <div class="timeline-content">
                        <div class="timeline-header">
                            <span class="timeline-category">{category.title()}</span>
                            <span class="timeline-time">{formatted_time}</span>
                        </div>
                        <div class="timeline-message">{html.escape(message[:150] + '...' if len(message) > 150 else message)}</div>
                    </div>
                </div>
"""
        
        html_content += """
            </div>
        </section>
"""
        
        return html_content
    
    def _get_html_footer(self) -> str:
        """Génère le pied de page HTML avec scripts JavaScript"""
        return f"""
        <footer class="report-footer">
            <p><i class="fas fa-shield-alt"></i> Rapport généré par le Système de Cybersécurité - 3GLD</p>
            <p><i class="fas fa-calendar"></i> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </footer>
    </div>

    <script>
        {self.js_scripts}
    </script>
</body>
</html>"""
    
    def _generate_css(self) -> str:
        """Génère les styles CSS pour le rapport"""
        theme = self.config.get('theme', 'dark')
        
        if theme == 'dark':
            bg_color = '#1a1a1a'
            text_color = '#ffffff'
            card_bg = '#2d2d2d'
            border_color = '#404040'
        else:
            bg_color = '#ffffff'
            text_color = '#333333'
            card_bg = '#f8f9fa'
            border_color = '#e9ecef'
        
        return f"""
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: {bg_color};
            color: {text_color};
            line-height: 1.6;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }}

        .report-header {{
            text-align: center;
            padding: 30px 0;
            border-bottom: 2px solid {border_color};
            margin-bottom: 30px;
        }}

        .report-header h1 {{
            font-size: 2.5rem;
            margin-bottom: 10px;
            color: #4CAF50;
        }}

        .header-info {{
            display: flex;
            justify-content: center;
            gap: 30px;
            font-size: 1.1rem;
            opacity: 0.8;
        }}

        .summary-section {{
            margin-bottom: 40px;
        }}

        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}

        .summary-card {{
            background: {card_bg};
            border-radius: 10px;
            padding: 20px;
            display: flex;
            align-items: center;
            border: 1px solid {border_color};
            transition: transform 0.3s ease;
        }}

        .summary-card:hover {{
            transform: translateY(-5px);
        }}

        .card-icon {{
            font-size: 2rem;
            margin-right: 20px;
        }}

        .card-content h3 {{
            font-size: 1.2rem;
            margin-bottom: 5px;
        }}

        .card-value {{
            font-size: 2rem;
            font-weight: bold;
            margin-bottom: 5px;
        }}

        .card-label {{
            opacity: 0.7;
        }}

        .antivirus {{ border-left: 4px solid #FF6384; }}
        .firewall {{ border-left: 4px solid #36A2EB; }}
        .notifications {{ border-left: 4px solid #FFCE56; }}
        .errors {{ border-left: 4px solid #FF9F40; }}

        .charts-section {{
            margin-bottom: 40px;
        }}

        .charts-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
            gap: 30px;
            margin-top: 20px;
        }}

        .chart-container {{
            background: {card_bg};
            border-radius: 10px;
            padding: 20px;
            border: 1px solid {border_color};
        }}

        .chart-container h3 {{
            text-align: center;
            margin-bottom: 20px;
            color: #4CAF50;
        }}

        .statistics-section {{
            margin-bottom: 40px;
        }}

        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 30px;
            margin-top: 20px;
        }}

        .stats-group {{
            background: {card_bg};
            border-radius: 10px;
            padding: 20px;
            border: 1px solid {border_color};
        }}

        .stats-group h3 {{
            color: #4CAF50;
            margin-bottom: 15px;
        }}

        .stats-group ul {{
            list-style: none;
        }}

        .stats-group li {{
            padding: 8px 0;
            border-bottom: 1px solid {border_color};
        }}

        .stats-group li:last-child {{
            border-bottom: none;
        }}

        .tables-section {{
            margin-bottom: 40px;
        }}

        .table-container {{
            background: {card_bg};
            border-radius: 10px;
            padding: 20px;
            border: 1px solid {border_color};
            margin-bottom: 30px;
        }}

        .table-wrapper {{
            overflow-x: auto;
            margin-top: 15px;
        }}

        .events-table {{
            width: 100%;
            border-collapse: collapse;
        }}

        .events-table th,
        .events-table td {{
            padding: 12px 15px;
            text-align: left;
            border-bottom: 1px solid {border_color};
        }}

        .events-table th {{
            background: rgba(76, 175, 80, 0.1);
            font-weight: bold;
            color: #4CAF50;
        }}

        .level-badge {{
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: bold;
        }}

        .level-debug {{ background: #6c757d; color: white; }}
        .level-info {{ background: #17a2b8; color: white; }}
        .level-warning {{ background: #ffc107; color: black; }}
        .level-error {{ background: #dc3545; color: white; }}
        .level-critical {{ background: #6f42c1; color: white; }}

        .events-section {{
            margin-bottom: 40px;
        }}

        .events-timeline {{
            margin-top: 20px;
        }}

        .timeline-event {{
            display: flex;
            align-items: flex-start;
            padding: 15px;
            margin-bottom: 15px;
            background: {card_bg};
            border-radius: 10px;
            border: 1px solid {border_color};
            border-left: 4px solid #4CAF50;
        }}

        .timeline-icon {{
            font-size: 1.5rem;
            margin-right: 15px;
            margin-top: 5px;
        }}

        .timeline-content {{
            flex: 1;
        }}

        .timeline-header {{
            display: flex;
            justify-content: space-between;
            margin-bottom: 8px;
        }}

        .timeline-category {{
            font-weight: bold;
            color: #4CAF50;
        }}

        .timeline-time {{
            opacity: 0.7;
            font-size: 0.9rem;
        }}

        .timeline-message {{
            line-height: 1.5;
        }}

        .timeline-warning {{ border-left-color: #ffc107; }}
        .timeline-error {{ border-left-color: #dc3545; }}
        .timeline-critical {{ border-left-color: #6f42c1; }}

        .report-footer {{
            text-align: center;
            padding: 30px 0;
            border-top: 2px solid {border_color};
            margin-top: 40px;
            opacity: 0.7;
        }}

        .report-footer p {{
            margin-bottom: 5px;
        }}

        section h2 {{
            font-size: 1.8rem;
            margin-bottom: 15px;
            color: #4CAF50;
            border-bottom: 2px solid #4CAF50;
            padding-bottom: 10px;
        }}

        @media (max-width: 768px) {{
            .container {{
                padding: 10px;
            }}
            
            .header-info {{
                flex-direction: column;
                gap: 10px;
            }}
            
            .charts-grid,
            .stats-grid {{
                grid-template-columns: 1fr;
            }}
            
            .summary-grid {{
                grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            }}
        }}
"""
    
    def _generate_js(self) -> str:
        """Génère le JavaScript pour les graphiques"""
        return """
        // Configuration globale Chart.js
        Chart.defaults.color = getComputedStyle(document.body).color;
        Chart.defaults.backgroundColor = 'rgba(76, 175, 80, 0.2)';
        Chart.defaults.borderColor = 'rgba(76, 175, 80, 1)';

        // Données des graphiques (à injecter dynamiquement)
        const chartsData = window.chartsData || {};

        // Graphique en camembert - Distribution des événements
        if (document.getElementById('pieChart') && chartsData.events_distribution) {
            new Chart(document.getElementById('pieChart'), {
                type: 'pie',
                data: {
                    labels: chartsData.events_distribution.labels,
                    datasets: [{
                        data: chartsData.events_distribution.data,
                        backgroundColor: chartsData.events_distribution.colors,
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: {
                            position: 'bottom'
                        }
                    }
                }
            });
        }

        // Graphique linéaire - Chronologie
        if (document.getElementById('timelineChart') && chartsData.timeline) {
            new Chart(document.getElementById('timelineChart'), {
                type: 'line',
                data: {
                    labels: chartsData.timeline.labels,
                    datasets: [{
                        label: 'Événements par heure',
                        data: chartsData.timeline.data,
                        borderColor: chartsData.timeline.color,
                        backgroundColor: chartsData.timeline.color + '20',
                        fill: true,
                        tension: 0.4
                    }]
                },
                options: {
                    responsive: true,
                    scales: {
                        y: {
                            beginAtZero: true
                        }
                    }
                }
            });
        }

        // Graphique en barres - Top événements
        if (document.getElementById('topEventsChart') && chartsData.top_events) {
            new Chart(document.getElementById('topEventsChart'), {
                type: 'bar',
                data: {
                    labels: chartsData.top_events.labels,
                    datasets: [{
                        label: 'Fréquence',
                        data: chartsData.top_events.data,
                        backgroundColor: chartsData.top_events.color + '80',
                        borderColor: chartsData.top_events.color,
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    scales: {
                        y: {
                            beginAtZero: true
                        }
                    }
                }
            });
        }

        // Graphique radar - Métriques de sécurité
        if (document.getElementById('securityChart') && chartsData.security_metrics) {
            new Chart(document.getElementById('securityChart'), {
                type: 'radar',
                data: {
                    labels: chartsData.security_metrics.labels,
                    datasets: [{
                        label: 'Score',
                        data: chartsData.security_metrics.data,
                        backgroundColor: 'rgba(76, 175, 80, 0.2)',
                        borderColor: 'rgba(76, 175, 80, 1)',
                        pointBackgroundColor: 'rgba(76, 175, 80, 1)',
                        pointBorderColor: '#fff',
                        pointHoverBackgroundColor: '#fff',
                        pointHoverBorderColor: 'rgba(76, 175, 80, 1)'
                    }]
                },
                options: {
                    responsive: true,
                    scales: {
                        r: {
                            beginAtZero: true,
                            max: 100
                        }
                    }
                }
            });
        }

        // Injection des données pour les graphiques
        document.addEventListener('DOMContentLoaded', function() {
            // Les données sont injectées par Python lors de la génération
        });

        // Fonctions utilitaires pour l'interactivité
        function toggleSection(sectionId) {
            const section = document.getElementById(sectionId);
            if (section) {
                section.style.display = section.style.display === 'none' ? 'block' : 'none';
            }
        }

        function exportSection(sectionId) {
            const section = document.getElementById(sectionId);
            if (section) {
                const printWindow = window.open('', '', 'width=800,height=600');
                printWindow.document.write('<html><head><title>Export</title></head><body>');
                printWindow.document.write(section.outerHTML);
                printWindow.document.write('</body></html>');
                printWindow.print();
                printWindow.close();
            }
        }
"""
    
    # Méthodes utilitaires
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse un timestamp ISO en objet datetime"""
        try:
            return datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
        except:
            return datetime.now()
    
    def _get_earliest_timestamp(self, log_data: Dict[str, List[Dict[str, Any]]]) -> str:
        """Trouve le timestamp le plus ancien"""
        earliest = datetime.now()
        
        for logs in log_data.values():
            for log in logs:
                timestamp = self._parse_timestamp(log.get('timestamp', ''))
                if timestamp < earliest:
                    earliest = timestamp
        
        return earliest.isoformat()
    
    def _get_latest_timestamp(self, log_data: Dict[str, List[Dict[str, Any]]]) -> str:
        """Trouve le timestamp le plus récent"""
        latest = datetime.min
        
        for logs in log_data.values():
            for log in logs:
                timestamp = self._parse_timestamp(log.get('timestamp', ''))
                if timestamp > latest:
                    latest = timestamp
        
        return latest.isoformat()


def main():
    """Démonstration de l'exportateur HTML"""
    print("🧪 Test de l'exportateur HTML...")
    
    # Création de données de test
    test_logs = {
        'antivirus': [
            {
                'timestamp': datetime.now().isoformat(),
                'levelname': 'INFO',
                'message': 'Scan completed - 1,234 files analyzed',
                'name': 'antivirus'
            },
            {
                'timestamp': (datetime.now() - timedelta(minutes=30)).isoformat(),
                'levelname': 'WARNING',
                'message': 'EICAR test file detected',
                'name': 'antivirus'
            }
        ],
        'firewall': [
            {
                'timestamp': datetime.now().isoformat(),
                'levelname': 'INFO',
                'message': 'IP 192.168.1.100 blocked - suspicious activity',
                'name': 'firewall'
            }
        ],
        'notifications': [],
        'system': [],
        'errors': []
    }
    
    # Création de l'exportateur
    exporter = HTMLExporter()
    
    # Simulation de l'export (sans fichiers réels)
    try:
        # Pour la démo, on va créer un fichier temporaire
        import tempfile
        import json
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False, encoding='utf-8') as f:
            for log in test_logs['antivirus']:
                f.write(json.dumps(log) + '\n')
            temp_log_file = f.name
        
        # Export
        output_file = exporter.export_logs_to_html(
            output_filename='test_report.html',
            log_files=[temp_log_file]
        )
        
        print(f"✅ Rapport HTML généré: {output_file}")
        
        # Nettoyage
        os.unlink(temp_log_file)
        
    except Exception as e:
        print(f"❌ Erreur: {e}")


if __name__ == "__main__":
    main()