#requires -Version 5.1
param([string]$ResultsDirectory = (Join-Path $PSScriptRoot 'results'))

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms.DataVisualization
Add-Type -AssemblyName System.Drawing
$ResultsDirectory = (Resolve-Path -LiteralPath $ResultsDirectory).Path
$summary = @(Import-Csv -LiteralPath (Join-Path $ResultsDirectory 'summary.csv'))
$metadata = @{}
Import-Csv -LiteralPath (Join-Path $ResultsDirectory 'metadata.csv') | ForEach-Object {
    $metadata[$_.key] = $_.value
}
$culture = [System.Globalization.CultureInfo]::InvariantCulture

function Number([string]$Value) { return [double]::Parse($Value, $culture) }
function Format-Number([string]$Value, [string]$Pattern = '0.000') {
    return (Number $Value).ToString($Pattern, $culture)
}
function Html([string]$Value) { return [System.Net.WebUtility]::HtmlEncode($Value) }

$operationNames = @{
    key_generation = 'Key generation'
    encryption = 'Encryption'
    decryption = 'Decryption'
}
$latency = @('key_generation', 'encryption', 'decryption') | ForEach-Object {
    $operation = $_
    $rows = @($summary | Where-Object { $_.suite -eq 'latency' -and $_.operation -eq $operation })
    if ($rows.Count -ne 1) { throw "Expected one latency row for $operation" }
    $rows[0]
}
$encryption = @($summary | Where-Object { $_.suite -eq 'workload' -and $_.operation -eq 'encryption' } |
    Sort-Object { [int]$_.message_points })
$decryption = @($summary | Where-Object { $_.suite -eq 'workload' -and $_.operation -eq 'decryption' } |
    Sort-Object { [int]$_.message_points })
if ($encryption.Count -eq 0 -or $encryption.Count -ne $decryption.Count) {
    throw 'Expected matching encryption and decryption workload rows'
}

function New-Chart([string]$Title, [string]$XTitle, [string]$YTitle) {
    $chart = New-Object System.Windows.Forms.DataVisualization.Charting.Chart
    $chart.Width = 1800
    $chart.Height = 1100
    $chart.BackColor = [System.Drawing.Color]::White
    $chart.AntiAliasing = 'All'
    $chart.TextAntiAliasingQuality = 'High'
    $chart.Font = New-Object System.Drawing.Font('Segoe UI', 13)
    $area = New-Object System.Windows.Forms.DataVisualization.Charting.ChartArea('Plot')
    $area.BackColor = [System.Drawing.Color]::White
    $area.AxisX.Title = $XTitle
    $area.AxisY.Title = $YTitle
    foreach ($axis in @($area.AxisX, $area.AxisY)) {
        $axis.TitleFont = New-Object System.Drawing.Font('Segoe UI', 16)
        $axis.LabelStyle.Font = New-Object System.Drawing.Font('Segoe UI', 13)
        $axis.LineColor = [System.Drawing.ColorTranslator]::FromHtml('#8C96A3')
        $axis.MajorGrid.LineColor = [System.Drawing.ColorTranslator]::FromHtml('#E1E6EC')
        $axis.MajorTickMark.LineColor = $axis.LineColor
    }
    $area.AxisX.MajorGrid.Enabled = $false
    $chart.ChartAreas.Add($area)
    $heading = $chart.Titles.Add($Title)
    $heading.Font = New-Object System.Drawing.Font('Segoe UI', 25, [System.Drawing.FontStyle]::Bold)
    $heading.ForeColor = [System.Drawing.ColorTranslator]::FromHtml('#172B4D')
    $subtitle = $chart.Titles.Add("Median and 10th-90th percentile spread across $($metadata.repeats) repeats")
    $subtitle.Font = New-Object System.Drawing.Font('Segoe UI', 14)
    $subtitle.ForeColor = [System.Drawing.ColorTranslator]::FromHtml('#526173')
    $footer = $chart.Titles.Add("$($metadata.curve) | $($metadata.build_config) | Validation included")
    $footer.Docking = 'Bottom'
    $footer.Font = New-Object System.Drawing.Font('Segoe UI', 11)
    return $chart
}

function Add-ErrorSeries($Chart, [string]$Name, [string]$Color) {
    $series = $Chart.Series.Add($Name)
    $series.ChartType = 'ErrorBar'
    $series.YValuesPerPoint = 3
    $series.Color = [System.Drawing.ColorTranslator]::FromHtml($Color)
    $series.BorderWidth = 2
    $series.IsVisibleInLegend = $false
    $series['ErrorBarStyle'] = 'Both'
    $series['ErrorBarCenterMarkerStyle'] = 'None'
    $series['PointWidth'] = '0.15'
    return $series
}

function Add-ErrorPoint($Series, [double]$X, [double]$Median, [double]$Lower, [double]$Upper) {
    $point = New-Object System.Windows.Forms.DataVisualization.Charting.DataPoint
    $point.XValue = $X
    $point.YValues = [double[]]@($Median, $Lower, $Upper)
    [void]$Series.Points.Add($point)
}

$chart = New-Chart 'ECC operation time' 'Operation' 'Time per operation (microseconds)'
try {
    $chart.ChartAreas[0].AxisY.Minimum = 0
    $chart.ChartAreas[0].AxisX.Interval = 1
    $chart.ChartAreas[0].AxisX.Minimum = 0.4
    $chart.ChartAreas[0].AxisX.Maximum = 3.6
    $bars = $chart.Series.Add('Median')
    $bars.ChartType = 'Column'
    $bars.Color = [System.Drawing.ColorTranslator]::FromHtml('#2864AC')
    $bars['PointWidth'] = '0.55'
    $errors = Add-ErrorSeries $chart 'Spread' '#172B4D'
    for ($i = 0; $i -lt $latency.Count; $i++) {
        $row = $latency[$i]
        $median = Number $row.median_us_per_operation
        $index = $bars.Points.AddXY($i + 1, $median)
        $bars.Points[$index].AxisLabel = $operationNames[$row.operation]
        [void]$chart.ChartAreas[0].AxisX.CustomLabels.Add(
            ($i + 0.6), ($i + 1.4), $operationNames[$row.operation])
        Add-ErrorPoint $errors ($i + 1) $median (Number $row.p10_us_per_operation) (Number $row.p90_us_per_operation)
    }
    $chart.SaveImage((Join-Path $ResultsDirectory 'operation_times.png'), 'Png')
} finally { $chart.Dispose() }

$chart = New-Chart 'ECC workload scaling' 'Message points per workload (log scale)' 'Total time (milliseconds, log scale)'
try {
    $chart.ChartAreas[0].AxisX.IsLogarithmic = $true
    $chart.ChartAreas[0].AxisX.LogarithmBase = 4
    $chart.ChartAreas[0].AxisX.Minimum = 1
    $chart.ChartAreas[0].AxisX.Maximum = 1300
    $chart.ChartAreas[0].AxisX.LabelStyle.Format = '0'
    $chart.ChartAreas[0].AxisX.MajorGrid.Enabled = $true
    $chart.ChartAreas[0].AxisY.IsLogarithmic = $true
    $chart.ChartAreas[0].AxisY.LabelStyle.Format = '0.###'
    $legend = New-Object System.Windows.Forms.DataVisualization.Charting.Legend('Operations')
    $legend.Docking = 'Bottom'
    $legend.Font = New-Object System.Drawing.Font('Segoe UI', 13)
    $chart.Legends.Add($legend)
    foreach ($operation in @('encryption', 'decryption')) {
        $color = if ($operation -eq 'encryption') { '#2864AC' } else { '#CB592F' }
        $rows = if ($operation -eq 'encryption') { $encryption } else { $decryption }
        $line = $chart.Series.Add($operationNames[$operation])
        $line.ChartType = 'Line'
        $line.Color = [System.Drawing.ColorTranslator]::FromHtml($color)
        $line.BorderWidth = 4
        $line.MarkerStyle = 'Circle'
        $line.MarkerSize = 10
        $errors = Add-ErrorSeries $chart "$operation spread" $color
        foreach ($row in $rows) {
            $x = Number $row.message_points
            $median = Number $row.median_total_ms
            [void]$line.Points.AddXY($x, $median)
            Add-ErrorPoint $errors $x $median (Number $row.p10_total_ms) (Number $row.p90_total_ms)
        }
    }
    $chart.SaveImage((Join-Path $ResultsDirectory 'workload_scaling.png'), 'Png')
} finally { $chart.Dispose() }

$operationRows = foreach ($row in $latency) {
    '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>' -f
        $operationNames[$row.operation], (Format-Number $row.median_us_per_operation),
        (Format-Number $row.p10_us_per_operation), (Format-Number $row.p90_us_per_operation),
        (Format-Number $row.operations_per_second '0')
}
$workloadRows = for ($i = 0; $i -lt $encryption.Count; $i++) {
    $enc = $encryption[$i]
    $dec = $decryption[$i]
    if ($enc.message_points -ne $dec.message_points) { throw 'Workload sizes do not match' }
    '<tr><td>{0}</td><td>{1}</td><td>{2} - {3}</td><td>{4}</td><td>{5} - {6}</td></tr>' -f
        $enc.message_points, (Format-Number $enc.median_total_ms '0.000000'),
        (Format-Number $enc.p10_total_ms '0.000000'), (Format-Number $enc.p90_total_ms '0.000000'),
        (Format-Number $dec.median_total_ms '0.000000'), (Format-Number $dec.p10_total_ms '0.000000'),
        (Format-Number $dec.p90_total_ms '0.000000')
}
$metadataRows = foreach ($key in @('started_utc', 'compiler', 'build_config', 'platform',
        'processor_identifier', 'logical_processors', 'curve', 'recipient', 'repeats',
        'latency_batch_size', 'clock', 'clock_period_ns', 'verified_operations_including_warmup')) {
    '<tr><th>{0}</th><td>{1}</td></tr>' -f (Html $key), (Html $metadata[$key])
}
$pointRatio = (Number $encryption[-1].message_points) / (Number $encryption[0].message_points)
$encryptionRatio = (Number $encryption[-1].median_total_ms) / (Number $encryption[0].median_total_ms)
$decryptionRatio = (Number $decryption[-1].median_total_ms) / (Number $decryption[0].median_total_ms)
$html = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ECC benchmark results</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:40px auto;padding:0 24px;color:#172b4d;line-height:1.55}
h1,h2{line-height:1.2}h1{font-size:34px}h2{margin-top:36px;font-size:23px}
table{border-collapse:collapse;width:100%;margin:16px 0;font-size:14px;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid #dfe5ec;padding:10px 12px;text-align:right}th{background:#edf3fa}
td:first-child,th:first-child{text-align:left}img{width:100%;height:auto}p,li{color:#40516a}
.metadata th{text-align:left;width:32%}.metadata td{text-align:left;overflow-wrap:anywhere}
@media print{body{margin:0;max-width:none}img,table{break-inside:avoid}h2{break-after:avoid}}
</style></head><body>
<h1>ECC benchmark results</h1>
<p>Measured public ECC functions on $(Html $metadata.curve). Each message is one curve point.
Key generation and encryption use fresh random scalars; decryption uses ciphertext prepared before timing.</p>
<h2>1. Operation cost</h2>
<p>Each of $($metadata.repeats) samples contains $($metadata.latency_batch_size) calls.
The table and error bars describe the distribution of batch-average times.
P10-P90 is the central 80% spread of repeated measurements, not a confidence interval or individual-call latency percentile.</p>
<img src="operation_times.png" alt="Bar chart of operation times with P10 to P90 error bars">
<table><thead><tr><th>Operation</th><th>Median (us/op)</th><th>P10 (us/op)</th><th>P90 (us/op)</th><th>Operations/s</th></tr></thead>
<tbody>$($operationRows -join "`n")</tbody></table>
<h2>2. Workload scaling</h2>
<p>Each sample processes the specified number of points once. Each workload is repeated $($metadata.repeats) times.
Both axes use logarithmic scales so the small and large workloads remain visible.</p>
<img src="workload_scaling.png" alt="Log-log line chart of encryption and decryption total time against message point count">
<table><thead><tr><th>Points</th><th>Encryption median (ms)</th><th>Encryption P10-P90 (ms)</th><th>Decryption median (ms)</th><th>Decryption P10-P90 (ms)</th></tr></thead>
<tbody>$($workloadRows -join "`n")</tbody></table>
<h2>3. Reading these results</h2>
<p>From $($encryption[0].message_points) to $($encryption[-1].message_points) points, workload size increases
by $($pointRatio.ToString('0.##', $culture)) times. Median encryption time increases by
$($encryptionRatio.ToString('0.##', $culture)) times and median decryption time by
$($decryptionRatio.ToString('0.##', $culture)) times. Compare these factors to assess how closely
the measured total time follows a proportional increase in workload.</p>
<p>The curve parameters and recipient key remain fixed throughout. These graphs measure operation cost
and workload growth; they do not establish how time changes with cryptographic key size.</p>
<h2>4. Measurement method and scope</h2>
<ul>
<li>Built using the recorded configuration. The timer is <code>std::chrono::steady_clock</code>.</li>
<li>Each function receives 128 warm-up calls. Operation ordering rotates across repeats; workload ordering is shuffled with seed 42.</li>
<li>Input generation, allocation, correctness checks, checksums, printing and file writing occur outside the timed section.</li>
<li>Timing includes function calls, result-buffer writes and all current validation, including repeated discovery of the generator order.</li>
<li>Timed encryption calls <code>encrypt()</code>; its random draws are included. Bob's scalar is 101 and his public key has full order 129, so no infinity-mask retries are needed.</li>
<li>Messages cycle through 1G to 128G. Decryption inputs use the same points with predetermined valid k values and are prepared before timing.</li>
<li>Every measured result is verified after timing; key generation is checked against public-key derivation, encryption by round trip, and decryption against its original point.</li>
<li>Percentiles use linear interpolation at rank p*(N-1). Small workloads and background activity can cause timing variation.</li>
<li>These measurements describe this small-field implementation. Workload size is a count of curve points; it is not plaintext bytes or cryptographic key size.</li>
</ul>
<h2>5. Run metadata</h2><table class="metadata"><tbody>$($metadataRows -join "`n")</tbody></table>
<p>Data: <a href="raw_samples.csv">raw samples</a> | <a href="summary.csv">summary table CSV</a> |
<a href="metadata.csv">complete metadata</a>.</p>
</body></html>
"@
Set-Content -LiteralPath (Join-Path $ResultsDirectory 'report.html') -Value $html -Encoding UTF8
Write-Output "Saved operation_times.png, workload_scaling.png and report.html in $ResultsDirectory"
