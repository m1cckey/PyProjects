import re
import pathlib
import argparse
import logging
import json
import os
import time
from collections import Counter, defaultdict
import pandas as pd
import numpy as np
from datetime import datetime, timedelta, timezone
from rich.console import Console
from rich.panel import Panel
import matplotlib.pyplot as plt
from urllib.parse import parse_qs, urlsplit
console = Console(highlight=False)
SUSPICIOUS_PATHS = {"/api", "/admin", "/env", "/venv", "/.admin", "/config.php"}

class guard:

    def __init__(self, log_path=None, auth_log_path=None):
        self.log_path = log_path
        logging.debug(f'{self.log_path}')
        access = self.parser_log(self.log_path) if log_path is not None else []
        auth = self.parser_auth_log(auth_log_path) if auth_log_path is not None else None
        self.analyze(access, auth)

    def analyze(self, access, auth=None):
        self.parsed_file = access
        self.sql = self.detect_sql_injection(self.parsed_file)
        logging.debug(f'{self.sql}')
        self.sus_ua = self.detect_sus_ua(self.parsed_file)
        logging.debug(f'{self.sus_ua}')
        self.auth_events = auth if auth is not None else []
        if auth is None:
            self.br_force = self.brute_force(self.parsed_file)
            self.username_enumeration = []
        else:
            self.br_force = self.detect_auth_failures(self.auth_events, "Brute force detected")
            self.username_enumeration = self.detect_auth_failures(
                self.auth_events, "Username enumeration detected"
            )
        self.scanners = self.detect_scanning(self.parsed_file)
        logging.debug(f'{self.scanners}')
        self.xss_attack = self.detect_xss(self.parsed_file)
        logging.debug(f'{self.xss_attack}')
        self.spikes = self.detect_spike(self.parsed_file)
        logging.debug(f'{self.spikes}')
        self.data = [
            *self.sql, *self.sus_ua, *self.br_force, *self.username_enumeration,
            *self.scanners, *self.xss_attack, *self.spikes,
        ]
        self.total_req = len(self.parsed_file)
        self.all_ips = [row["IP"] for row in self.parsed_file]
        self.total_sus_req = len(self.data)
        self.unic_sus_ip = {elem["IP"] for elem in self.data if "IP" in elem}
        self.anomalies_count = {
                        'SQL Injection detected': 0,
                        'Sus UA': 0,
                        'Brute force detected': 0,
                        'Username enumeration detected': 0,
                        'Scanning detected': 0,
                        'XSS attack detected': 0,
                        'Error spike detected': 0
                        }


    def display_report(self):
        for description in self.anomalies_count:
            self.anomalies_count[description] = 0
        for elem in self.data:
            for key, value in elem.items():
                if key == 'Description':
                    logging.debug(f'{value}')
                    logging.debug(f'{self.anomalies_count[value]}')
                    self.anomalies_count[value] += 1
        return self.total_req, len(tuple(self.unic_sus_ip)), self.anomalies_count, len(set(self.all_ips))



                    

        
    def parser_log(self, path: str) -> list:
        with open(path, encoding="utf-8") as file:
            return guard.parse_access_lines(file)

    @staticmethod
    def parse_access_lines(lines) -> list:
        result = []
        parse_errors = 0
        regex = r'(?P<IP>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) (?P<auth_user>\w+|\-) (?P<remote_user>\w+|\-) (?P<date>\[\d{1,2}\/\w{3}\/\d{4}\:\d{2}\:\d{2}\:\d{2} [+-]\d+\]) (?P<full_method>\"[^\"]+\") (?P<status>\d{3}) (?P<size>\d+|-) (?P<http_refer>\"[^\"]+\") (?P<UA>\"[^\"]+\")'
        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            match = re.search(regex, line)
            if match:
                ip = match.group('IP')
                auth_user = match.group('auth_user')
                remote_user = match.group('remote_user')
                dt = match.group('date')
                try:
                    dt = datetime.strptime(dt, "[%d/%b/%Y:%H:%M:%S %z]")
                except ValueError:
                    parse_errors += 1
                    continue
                date = pd.to_datetime(dt)
                full_method = match.group('full_method')
                status = match.group('status')
                size = match.group('size')
                http_refer = match.group('http_refer')
                ua = match.group('UA')
                log = {
                    "line_number": line_number,
                    "IP": ip,
                    "auth_user": auth_user,
                    "remote_user": remote_user,
                    "date": date,
                    "full_method": full_method,
                    "status": int(status),
                    "size": size,
                    "http_refer": http_refer,
                    "UA": ua
                }
                result.append(log)
            else:
                parse_errors += 1
                continue
        if parse_errors:
            logging.warning(f"Пропущено строк из-за ошибок разбора: {parse_errors}") 
        return result




    @staticmethod
    def parser_auth_log(path) -> list:
        with open(path, encoding="utf-8") as file:
            return guard.parse_auth_lines(file)

    @staticmethod
    def parse_auth_lines(lines) -> list:
        events = []
        parse_errors = 0
        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                continue

            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("Expected an object")
                ip, username, result = record["ip"], record["username"], record["result"]
                if not all(isinstance(value, str) and value for value in (ip, username, result)):
                    raise ValueError("Invalid auth fields")
                date = datetime.fromisoformat(record["timestamp"])
            except (KeyError, TypeError, ValueError):
                parse_errors += 1
                continue

            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)

            events.append({
                "IP": ip,
                "username": username,
                "result": result,
                "date": date.astimezone(timezone.utc),
                "line_number": line_number,
            })

        if parse_errors:
            logging.warning("Пропущено строк auth.log из-за ошибок разбора: %d", parse_errors)
        return events

    @staticmethod
    def detect_auth_failures(events, description, threshold=5, window_seconds=60) -> list:
        enumeration = description == "Username enumeration detected"
        outcomes = {"wrong_password", "invalid_user"} if enumeration else {"wrong_password"}
        by_ip = defaultdict(list)
        for event in events:
            if event["result"] in outcomes:
                by_ip[event["IP"]].append(event)

        alerts = []
        duration = timedelta(seconds=window_seconds)
        for ip, rows in by_ip.items():
            rows.sort(key=lambda event: event["date"])
            left = 0
            usernames = Counter()
            best_score = (0, 0)
            best_bounds = (0, 0)
            for right, event in enumerate(rows):
                usernames[event["username"]] += 1
                while event["date"] - rows[left]["date"] > duration:
                    username = rows[left]["username"]
                    usernames[username] -= 1
                    if usernames[username] == 0:
                        del usernames[username]
                    left += 1

                attempts = right - left + 1
                count = len(usernames) if enumeration else attempts
                score = (count, attempts)
                if count >= threshold and score > best_score:
                    best_score = score
                    best_bounds = (left, right + 1)

            if best_score[0]:
                start, stop = best_bounds
                matching = rows[start:stop]
                alerts.append({
                    "Description": description,
                    "IP": ip,
                    "date": matching[0]["date"],
                    "end_date": matching[-1]["date"],
                    "attemps": len(matching),
                    "distinct_usernames": len({event["username"] for event in matching}),
                    "line_numbers": [event["line_number"] for event in matching],
                })
        return alerts

    @staticmethod
    def match_query(regex, full_method):
        parts = full_method.strip('"').split(maxsplit=2)
        if len(parts) < 2:
            return None

        try:
            query = urlsplit(parts[1]).query
        except ValueError:
            return None

        for values in parse_qs(query).values():
            for value in values:
                match = re.search(regex, value, re.IGNORECASE)
                if match is not None:
                    return match
        return None

    def detect_sql_injection(self, data: list) -> list:
        regex = r'(?P<pattern>(OR 1=1|\' OR |UNION SELECT|DROP TABLE|DELETE|INSERT|UPDATE|\-\-|\/\*))'
        result = []
        for item  in data:
            match = self.match_query(regex, item["full_method"])
            if match:
                triplet = {"Pattern": match.group('pattern'),
                            "Method": item['full_method'],
                            "line_number": item.get("line_number"),
                            "IP": item['IP'], 
                            "Description": 'SQL Injection detected'}
                result.append(triplet)
        return result


    def detect_sus_ua(self, data: list) -> list:
        regex = r'(?P<pattern>(sqlmap|nikto|gobuster|dirbuster|dirb|nmap|curl|wget|python-urllib|wpscan|burp|acunetix|nessus|metasploit|hydra|zgrab|masscan))'
        result = []
        for item  in data:
            match = re.search(regex, item['UA'], re.IGNORECASE)
            if match:
                triplet = {"IP": item['IP'],
                            "Pattern": match.group('pattern'),
                            "Description": 'Sus UA',
                            "Method": item['full_method'],
                            "line_number": item.get("line_number")}
                        
                result.append(triplet)
        return result

    def brute_force(self, data: list, threshhold: int = 5) -> list:
        if not data: return []
        df = pd.DataFrame(data)
        df = df[df['status'].isin([401, 403])]
        invalid = df.groupby('IP').filter(lambda x: x['status'].count() >= threshhold)
        attemps = invalid["IP"].value_counts()
        invalid = invalid.drop_duplicates(subset=['IP'])
        invalid = invalid.to_dict('records')
        for elems in invalid:
            elems['attemps'] = int(attemps.get(elems["IP"], 0))
            elems['Description'] = 'Brute force detected'
        return invalid



    @staticmethod
    def request_path(full_method):
        parts = full_method.strip('"').split(maxsplit=2)
        if len(parts) < 2:
            return None

        try:
            return urlsplit(parts[1]).path or "/"
        except ValueError:
            return None

    def detect_scanning(self, data: list, treshhold: int = 5) -> list:
        by_ip = defaultdict(list)
        for row in data:
            if row["status"] == 404:
                path = self.request_path(row["full_method"])
                if path is not None and path.rstrip("/") in SUSPICIOUS_PATHS:
                    by_ip[row["IP"]].append((path.rstrip("/"), row))

        alerts = []
        for rows in by_ip.values():
            paths = {path for path, _ in rows}
            if len(paths) >= treshhold:
                alert = rows[0][1].copy()
                alert.update({
                    "Description": "Scanning detected",
                    "attemps": len(rows),
                    "distinct_paths": len(paths),
                    "line_numbers": [row.get("line_number") for _, row in rows],
                })
                alerts.append(alert)
        return alerts

    def detect_xss(self, data: list) -> list:
        result = []
        regex = r'(?P<pattern>(on\w+\s=[^\"]*)|(<.+>)|(javascript))'
        for line in data:
            match = self.match_query(regex, line["full_method"])
            if match:
                triplet = {
                    "Pattern": match.group('pattern'),
                    "IP": line['IP'],
                    "full method": line['full_method'],
                    "line_number": line.get("line_number"),
                    "Description": 'XSS attack detected'
                }
                result.append(triplet)
        return result



    def detect_spike(self, data: list) -> list:
        res =[]
        if not data: return []
        df = pd.DataFrame(data)
        df = df[df['status'].isin([500, 502, 503])]
        if df.empty: return []
        df['date'] = pd.to_datetime(df['date'])
        df['round_time'] = df['date'].dt.floor('min')
        invalid = df.groupby(['round_time']).size()
        arr = np.array(invalid)
        mn = np.mean(arr)
        st = np.std(arr)
        if st == 0: return []
        z_score = (arr-mn)/st
        mask = z_score > 2
        outliers = invalid[mask]
        for time, count in outliers.items():
            dict_of_spikes ={
                "time": str(time),
                "Errors": count,
                "Description": "Error spike detected"
            }
        
            res.append(dict_of_spikes)
        return res





    def output(self, data) -> str:
        total_requests, unic_sus_ip, anomalies_count, all_ips = data
        first_line = f'[bold white]Total requests: {total_requests}[/bold white]\n'
        second_line = f'[bold white]Total unic IPs: {all_ips}[/bold white]\n'
        third_line = f'[bold yellow]IPs with anomalies: {unic_sus_ip}[/bold yellow]\n'
        other_lines = ' '.join(list((f'{key}: {value}\n' for key, value in anomalies_count.items())))
        return Panel.fit(str(first_line) + str(second_line) + str(third_line) + f'[bold red]{str(other_lines)}[/bold red]', border_style = "bold white", title = "Statistics", title_align='center')


    def show_stat(self):
        console.print(self.output(self.display_report()), justify='center')

    

               




    def pie_graphics(self) -> None:
        sizes = []
        labels = []
        colors = ["#FFB3B3","#9ac9f8","#9bff9b", "#9994FF", "#FEFEA1", "#FF94CA", "#89f8f3"]

        df = pd.DataFrame(self.parsed_file)
        df = df.groupby(['status']).size()
        for key, value in dict(df).items():
            key = str(key)
            value = int(value)
            sizes.append(value)
            labels.append(key)
        plt.pie(sizes, colors=colors, labels=labels, startangle=140, autopct='%1.f%%', labeldistance=10)
        plt.legend(bbox_to_anchor = (-0.16, 0.45, 0.25, 0.25), loc = 'best', labels = labels)
        plt.axis('equal')
        plt.title('Error Distribution')
        plt.show()

  

    def line_graphics(self) -> None:
        ax = []
        oy = []
        df = pd.DataFrame(self.parsed_file)
        df = df[df['status'].isin([500, 502, 503])]
        df['round_time'] = df['date'].dt.floor('min')
        df = df.groupby(['round_time']).size()
        for x, y in dict(df).items():
            ax.append(x)
            oy.append(y)
        plt.plot(ax,oy)
        plt.title('5XX Eroors Distribution')
        plt.xlabel('Time')
        plt.ylabel('Amount')
        plt.show()


class LogTail:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.file = None
        self.identity = None
        self.skip_fragment = False
        self.open_file(at_end=True)

    def open_file(self, *, at_end=False):
        try:
            self.file = self.path.open("rb")
        except FileNotFoundError:
            return

        stat = os.fstat(self.file.fileno())
        self.identity = stat.st_dev, stat.st_ino
        self.skip_fragment = False
        if at_end and stat.st_size:
            self.file.seek(-1, os.SEEK_END)
            self.skip_fragment = self.file.read(1) != b"\n"

    def read_lines(self):
        if self.file is None:
            self.open_file()
        if self.file is None:
            return []

        stat = os.fstat(self.file.fileno())
        if stat.st_size < self.file.tell():
            self.file.seek(0)
            self.skip_fragment = False

        lines = self.read_complete_lines()
        try:
            current = self.path.stat()
        except FileNotFoundError:
            return lines

        if (current.st_dev, current.st_ino) != self.identity:
            self.close()
            self.open_file()
            if self.file is not None:
                lines.extend(self.read_complete_lines())
        return lines

    def read_complete_lines(self):
        chunk = self.file.read()
        complete, ending, fragment = chunk.rpartition(b"\n")
        if fragment:
            self.file.seek(-len(fragment), os.SEEK_CUR)
        if not ending:
            return []

        lines = complete.decode("utf-8", errors="replace").split("\n")
        if self.skip_fragment:
            self.skip_fragment = False
            del lines[0]
        return lines

    def close(self):
        if self.file is not None:
            self.file.close()
            self.file = None


def watch_logs(access_path, auth_path, report_path, interval):
    access = LogTail(access_path)
    auth = None
    try:
        auth = LogTail(auth_path)
        with report_path.open("a", encoding="utf-8") as output:
            logging.info("Guardian запущен, интервал отчётов %d с", interval)
            logging.info("Файл отчётов: %s", report_path)
            detector = guard()
            access_lines, auth_lines = [], []
            started_at = datetime.now(timezone.utc)
            deadline = time.monotonic() + interval
            while True:
                access_lines.extend(access.read_lines())
                auth_lines.extend(auth.read_lines())
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(1, remaining))
                    continue

                ended_at = datetime.now(timezone.utc)
                parsed_access = detector.parse_access_lines(access_lines)
                parsed_auth = detector.parse_auth_lines(auth_lines)
                detector.analyze(parsed_access, parsed_auth)
                total, alert_ips, counts, unique_ips = detector.display_report()
                report = {
                    "window_start": started_at.isoformat(),
                    "window_end": ended_at.isoformat(),
                    "access_lines": sum(bool(line.strip()) for line in access_lines),
                    "auth_lines": sum(bool(line.strip()) for line in auth_lines),
                    "parsed_requests": total,
                    "parsed_auth_events": len(parsed_auth),
                    "unique_request_ips": unique_ips,
                    "ips_with_alerts": alert_ips,
                    "alerts_by_rule": counts,
                }
                output.write(json.dumps(report, ensure_ascii=False) + "\n")
                output.flush()
                logging.info("Отчёт сохранён: %d запросов, %d событий входа, %d алертов",
                             total, len(parsed_auth), sum(counts.values()))
                access_lines.clear()
                auth_lines.clear()
                started_at = ended_at
                deadline += interval
    except KeyboardInterrupt:
        logging.info("Guardian остановлен")
    finally:
        access.close()
        if auth is not None:
            auth.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('-l', '--logs', required=True, help='path to acces.log')
    parser.add_argument('--auth-logs', type=pathlib.Path, help='path to auth.log (JSON Lines)')
    parser.add_argument('--follow', action='store_true', help='watch both logs for new lines')
    parser.add_argument('--interval', type=int, default=180, help='report interval in seconds')
    parser.add_argument('--report-file', type=pathlib.Path, default=pathlib.Path('guardian-reports.jsonl'),
                        help='JSONL file for periodic reports')
    parser.add_argument('-v', '--verbose', action='store_true', help='debug mode')
    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format='%(levelname)s: %(message)s')
    else:
        logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

    acces_log_path = pathlib.Path(args.logs)
    if args.follow:
        if args.auth_logs is None:
            parser.error("--follow requires --auth-logs")
        if args.interval <= 0:
            parser.error("--interval must be positive")
        if args.report_file.resolve() in {acces_log_path.resolve(), args.auth_logs.resolve()}:
            parser.error("--report-file must differ from the input logs")
        watch_logs(acces_log_path, args.auth_logs, args.report_file, args.interval)
    else:
        guardian = guard(acces_log_path, auth_log_path=args.auth_logs)
        guardian.show_stat()
