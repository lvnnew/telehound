# Optional VHS tape (https://github.com/charmbracelet/vhs) for regenerating assets/demo.gif
Output assets/demo.gif
Set FontSize 14
Set Width 1100
Set Height 700
Set Theme "Catppuccin Mocha"
Set Padding 16

Type "telehound who-can node/prod-db-01 --snapshot examples/demo.json"
Enter
Sleep 1.5s
Type "telehound what-can bob --snapshot examples/demo.json"
Enter
Sleep 1.5s
Type "telehound risks --snapshot examples/demo.json"
Enter
Sleep 2s
