"""Render aggregate reports as self-contained, script-free local HTML."""
import argparse
import html
import json
from pathlib import Path
from ai_audit import write_new, STATUSES, OUTCOMES, LIMITATIONS

EVIDENCE = {'dns_domain_match', 'proxy_domain_match', 'connection_domain_match', 'process_name_match'}


def render(report):
    """Reject detail reports and small counts, even if caller mislabels a report."""
    keys = {'tool_version', 'report_type', 'min_group_size', 'suppression_applied', 'summary', 'limitations'}
    if (not isinstance(report, dict) or set(report) != keys or report['report_type'] != 'aggregate'
            or type(report['min_group_size']) is not int or report['min_group_size'] < 5
            or type(report['suppression_applied']) is not bool
            or not isinstance(report['summary'], list) or len(report['summary']) > 10000):
        raise ValueError('Dashboard accepts only aggregate reports with k >= 5')
    rows = []
    for cell in report['summary']:
        if (not isinstance(cell, dict) or set(cell) != {'service', 'policy', 'outcome', 'evidence', 'events', 'distinct_devices'}
                or not isinstance(cell['service'], str) or len(cell['service']) > 80
                or cell['policy'] not in STATUSES or cell['outcome'] not in OUTCOMES
                or cell['evidence'] not in EVIDENCE
                or type(cell['events']) is not int or type(cell['distinct_devices']) is not int
                or cell['distinct_devices'] < report['min_group_size']
                or cell['events'] < cell['distinct_devices']):
            raise ValueError('Invalid aggregate cell')
        rows.append('<tr>' + ''.join('<td>' + html.escape(str(cell[k])) + '</td>'
                    for k in ('service', 'policy', 'outcome', 'evidence', 'events', 'distinct_devices')) + '</tr>')
    status = ('Small cells were withheld in full.' if report['suppression_applied'] else
              'No matched cells fell below this threshold.')
    return '''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>OIRT AI Security — Local aggregate dashboard</title><style>
body{font:16px system-ui,sans-serif;background:#101b2c;color:#edf2fa;margin:0;padding:4vw}
main{max-width:1200px;margin:auto}h1{font-size:2.4rem;margin-bottom:.3em}
.sub{color:#82d8c8}section{background:#1b2b42;border:1px solid #40536b;padding:1.3rem;border-radius:12px;margin:1.5rem 0}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;text-align:left}th,td{padding:1rem .7rem;border-bottom:1px solid #40536b}
th{color:#82d8c8}p{line-height:1.6}footer{color:#b4c4d8}code{color:#82d8c8}
</style></head><body><main><p class="sub">OFFLINE · AGGREGATED · AUTHORIZED METADATA</p>
<h1>OIRT AI Security</h1><p>Local security &amp; governance evidence · v0.4.0</p>
<section><h2>Privacy threshold: ''' + str(report['min_group_size']) + ''' distinct devices per cell</h2><p>''' + status + '''
Hidden cells have no labels or totals here. Device counts belong to each cell and must not be summed.
An empty table can mean no matches or only suppressed cells.</p></section><section><h2>Visible metadata matches</h2>
<div class="scroll"><table><thead><tr><th>Service</th><th>Policy</th><th>Outcome</th><th>Evidence</th><th>Records</th><th>Distinct devices</th></tr></thead><tbody>''' + ''.join(rows) + '''</tbody></table></div></section>
<footer><p>''' + html.escape(LIMITATIONS) + '''</p><p>No external resources, scripts, telemetry, filters, device drill-down or live collection.
Report values are supplied by the operator and are not authenticated.</p></footer></main></body></html>'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.report.open('rb') as source:
            data = source.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            raise ValueError('Report too large')
        write_new(args.output, render(json.loads(data)))
    except (OSError, ValueError, TypeError, KeyError):
        parser.exit(1, 'Dashboard failed: expected a valid aggregate report with k >= 5 and a new output file.\n')


if __name__ == '__main__':
    main()
