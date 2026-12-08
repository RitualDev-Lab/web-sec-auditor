# Charm VHS script — web-sec-auditor - Unified DAST + SAST + SARIF Auto-Patcher
Output assets/demo.gif
Set Shell "bash"
Set FontSize 16
Set Width 920
Set Height 480
Set Theme "TokyoNight"
Set TypingSpeed 28ms

Type "# Problem: Separate header, SAST, secret & CVE scanners miss tainted dataflows"
Enter
Sleep 300ms
Type "npx -y @ritualdev-lab/web-sec-auditor audit . --threshold HIGH"
Enter
Sleep 2s
Sleep 3.5s
