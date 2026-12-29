# Assets

| File | What |
|------|------|
| `demo.png` | Terminal showcase (`who-can`, `what-can`, `risks` on the demo snapshot) |
| `demo.svg` | Vector version of the same CLI output |
| `report-dark.png` | HTML report — dark theme (hero + score cards + risks) |
| `report-light.png` | HTML report — light theme |
| `report-matrix.png` | HTML report — searchable access matrix + drill-down |

Regenerate the HTML shots after UI changes:

```bash
go run ./cmd/telehound report --snapshot examples/demo.json --html /tmp/telehound-report.html
# open in a browser and capture viewports
```
