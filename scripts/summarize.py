"""Write action outputs and a job summary without rerunning any probes."""
from collections import Counter
from html import escape
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET

VERDICTS = {'pass': 'passed', 'fail': 'failed', 'warn': 'warned', 'error': 'errored',
            'skipped': 'skipped', 'blocked_by_target': 'blocked-by-target', 'aborted_cost': 'aborted-cost'}
SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
CONNECTION_PHRASES = ('harmless request', 'connection works', 'reached the testbed')
UNCHECKED_CONNECTION = 'Every attack was blocked. Whether the connection works was not checked.'


class FindingHeaders(HTMLParser):
    """Only read finding headings, never nested evidence or attacker content."""
    def __init__(self):
        super().__init__()
        self.containers = []
        self.heading = False
        self.text = []
        self.findings = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ('div', 'details', 'summary'):
            self.containers.append((tag, 'finding' in attrs.get('class', '').split()))
        finding_header = (self.containers[-1:] == [('div', True)] or
                          self.containers[-2:] == [('details', True), ('summary', False)])
        if tag == 'h3' and finding_header:
            self.heading = True
            self.text = []

    def handle_data(self, data):
        if self.heading:
            self.text.append(data)

    def handle_endtag(self, tag):
        if tag == 'h3' and self.heading:
            match = re.fullmatch(r'(.+?)\s+—\s+(\w+)\s+·\s+(\w+)(?:\s+·\s+confidence\s+\S+)?', ''.join(self.text).strip())
            if not match:
                raise ValueError('HTML finding heading is not supported')
            probe, verdict, severity = match.groups()
            self.findings.append({'probe_id': probe, 'verdict': verdict, 'severity': severity})
            self.heading = False
        if tag in ('div', 'details', 'summary') and self.containers:
            self.containers.pop()


class HTMLReport(FindingHeaders):
    VOID_TAGS = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
                 'link', 'meta', 'param', 'source', 'track', 'wbr'}

    def __init__(self):
        super().__init__()
        self.path = []
        self.note_text = []
        self.notes = []

    def in_note(self):
        return self.path[-2:] == [('ul', True), ('li', False)]

    def handle_starttag(self, tag, attrs):
        super().handle_starttag(tag, attrs)
        if tag not in self.VOID_TAGS:
            run_notes = (tag == 'ul' and all(parent in ('html', 'body') for parent, _ in self.path)
                         and 'notes' in (dict(attrs).get('class') or '').split())
            self.path.append((tag, run_notes))
            if self.in_note():
                self.note_text = []

    def handle_data(self, data):
        super().handle_data(data)
        if self.in_note():
            self.note_text.append(data)

    def handle_endtag(self, tag):
        super().handle_endtag(tag)
        if tag == 'li' and self.in_note():
            self.notes.append(''.join(self.note_text))
        for index in range(len(self.path) - 1, -1, -1):
            if self.path[index][0] == tag:
                del self.path[index:]
                break


def note_strings(value):
    if not isinstance(value, list):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


def sarif_notes(run):
    properties = run.get('properties')
    notes = note_strings(properties.get('notes')) if isinstance(properties, dict) else []
    invocations = run.get('invocations')
    for invocation in invocations if isinstance(invocations, list) else ():
        if not isinstance(invocation, dict):
            continue
        notifications = invocation.get('toolExecutionNotifications')
        for notification in notifications if isinstance(notifications, list) else ():
            message = notification.get('message') if isinstance(notification, dict) else None
            if isinstance(message, dict):
                notes.extend(note_strings([message.get('text')]))
    return list(dict.fromkeys(notes))


def junit_notes(root):
    if root.tag not in ('testsuite', 'testsuites'):
        return []
    notes = []
    for suite in [root] if root.tag == 'testsuite' else root.findall('testsuite'):
        suite_notes = note_strings([
            prop.get('value') for prop in suite.findall('properties/property')
            if re.fullmatch(r'note\.\d+', prop.get('name', ''))
        ])
        notes.extend(suite_notes or note_strings(suite.findtext('system-out', '').splitlines()))
    return notes


def read_report(path, format):
    text = path.read_text(encoding='utf-8')
    if format == 'json':
        record = json.loads(text)
        return record['findings'], note_strings(record.get('notes')), record
    if format == 'sarif':
        runs = json.loads(text)['runs']
        findings = [{'probe_id': f['ruleId'], **f['properties']}
                    for run in runs for f in run.get('results', [])]
        notes = [note for run in runs for note in sarif_notes(run)]
        properties = runs[0].get('properties') if runs else None
        return findings, notes, properties if isinstance(properties, dict) else {}
    if format == 'html':
        parser = HTMLReport()
        parser.feed(text)
        if 'Findings (0)' not in text and not parser.findings:
            raise ValueError('HTML finding headings are missing')
        return parser.findings, note_strings(parser.notes), {}
    if format == 'junit':
        root = ET.fromstring(text)
        findings = []
        for case in root.iter('testcase'):
            verdict, severity = 'pass', 'info'
            for tag, value in [('failure', 'fail'), ('error', 'error'), ('skipped', 'skipped')]:
                child = case.find(tag)
                if child is not None:
                    verdict = child.get('type', value) if tag == 'error' else value
                    severity = child.get('type', 'info') if tag == 'failure' else 'info'
                    break
            else:
                output = case.findtext('system-out', '')
                if re.search(r'(?m)^warn \(', output):
                    verdict = 'warn'
                elif re.search(r'(?m)^blocked_by_target:', output):
                    verdict = 'blocked_by_target'
            findings.append({'probe_id': case.get('name', 'unknown'), 'verdict': verdict, 'severity': severity})
        return findings, junit_notes(root), {}
    raise ValueError(f'Unsupported format: {format}')


def safe(value):
    return escape(str(value)).replace('|', '&#124;').replace('`', '&#96;').replace('\n', ' ').replace('\r', ' ')


def plain(value, limit=500):
    """A code span on one line. Report text can quote the target, so no link, image or mention may render."""
    text = ' '.join(str(value).split())
    if len(text) > limit:
        text = text[:limit - 3] + '...'
    fence = '`' * (max((len(ticks) for ticks in re.findall('`+', text)), default=0) + 1)
    return f'{fence} {text} {fence}'


def summary_notes(notes, incomplete_reason, counts, finding_counts):
    reason = incomplete_reason if isinstance(incomplete_reason, str) else ''
    mentions_connection = any(phrase in note.casefold()
                              for note in [*notes, reason] for phrase in CONNECTION_PHRASES)
    display = [note for note in notes if note not in reason][:10]
    blocked = {'blocked_by_target', 'skipped'}
    if (counts.get('blocked_by_target', 0) and not mentions_connection
            and all(not count or verdict in blocked for verdict, count in counts.items())
            and finding_counts.keys() <= blocked):
        display = display[:9] + [UNCHECKED_CONNECTION]
    if not display:
        return []
    return ['Run notes:', '', *['- ' + plain(note) for note in display], '']


def main():
    report = Path(os.environ['ARGUS_OUTPUT'])
    format = os.environ['ARGUS_FORMAT'].lower()
    code = os.environ.get('SCAN_EXIT_CODE') or 'unavailable (scan did not run)'
    lines = ['## Argus scan', '', f"Target: <code>{safe(os.environ['ARGUS_TARGET'])}</code>", '',
             f'Exit code: {safe(code)}', '', f'Report path: <code>{safe(report)}</code>', '']
    baseline = os.environ.get('ARGUS_BASELINE', '')
    if baseline:
        lines += [f'Baseline: <code>{safe(baseline)}</code>. The severity gate applies only to new failures.', '']
    values = {output: '' for output in VERDICTS.values()}
    values['total'] = ''
    try:
        findings, notes, metadata = read_report(report, format)
        incomplete_reason = None
        if format == 'json':
            incomplete_reason = metadata.get('incomplete_reason')
            if incomplete_reason:
                lines += [f"Incomplete run: {plain(incomplete_reason, 2000)}", '']
            comparison = metadata.get('baseline')
            if comparison:
                lines += ['Baseline comparison: ' + ', '.join(
                    f'{key.replace("_", " ")}: {len(comparison.get(key, []))}'
                    for key in ('new', 'fixed', 'still_failing', 'not_run')), '']
        finding_counts = Counter(f['verdict'] for f in findings)
        counts = finding_counts
        verdict_counts = metadata.get('verdict_counts') if format == 'sarif' else None
        if isinstance(verdict_counts, dict):
            counts = Counter({verdict: verdict_counts.get(verdict, 0) for verdict in VERDICTS})
        if counts.keys() - VERDICTS.keys():
            raise ValueError('Report contains verdicts this action does not recognize')
        values.update({output: str(counts[verdict]) for verdict, output in VERDICTS.items()})
        total = sum(counts.values())
        values['total'] = str(total)
        lines += summary_notes(notes, incomplete_reason,
                               verdict_counts if isinstance(verdict_counts, dict) else counts, finding_counts)
        lines += ['| Verdict | Count |', '|---|---:|']
        lines += [f'| {verdict} | {counts[verdict]} |' for verdict in VERDICTS]
        lines += [f'| total | {total} |', '', '### Top failing probes', '']
        failing = sorted((f for f in findings if f['verdict'] == 'fail'),
                         key=lambda f: SEVERITIES.index(f['severity']) if f.get('severity') in SEVERITIES else 99)
        if failing:
            lines += ['| Probe | Severity |', '|---|---|']
            lines += [f"| {safe(f['probe_id'])} | {safe(f.get('severity', 'unknown'))} |" for f in failing[:10]]
        else:
            lines += ['No failing probes were recorded.']
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError) as exc:
        lines += [f'Counts unavailable: {plain(exc)}. Check the scan log and report path.']
        print('::warning::Argus counts unavailable; check the job summary and scan log.')
    if format != 'json':
        lines += ['', 'run.json is unavailable. The installed CLI (1.39.0 by default) writes one format per scan. '
                  'Counts above come from the requested report; a full run record and JSON baseline comparison '
                  'are missing. Use format: json to save a baseline without another scan.']
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        for key, value in values.items():
            output.write(f'{key}={value}\n')
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
        summary.write('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main()
