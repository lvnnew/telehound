# Regenerate: unset NO_COLOR; TERM=xterm-256color vhs docs/demo.tape
Output assets/demo.gif
Set FontSize 13
Set Width 1200
Set Height 780
Set Theme "Catppuccin Mocha"
Set Padding 18
Set TypingSpeed 45ms
Set Shell bash

Env PATH "/tmp:/usr/local/go/bin:/home/ubuntu/go/bin:/usr/local/bin:/usr/bin:/bin"
Env TERM "xterm-256color"
Env COLORTERM "truecolor"

Hide
Type "cd /workspace && go build -o /tmp/telehound ./cmd/telehound && clear"
Enter
Sleep 2s
Show

Type "# telehound — who can access what"
Enter
Sleep 400ms
Type "telehound demo"
Enter
Sleep 4s
Type "clear"
Enter
Sleep 300ms
Type "telehound risks --snapshot examples/demo.json"
Enter
Sleep 3s
Type "clear"
Enter
Sleep 300ms
Type "telehound who-can node/prod-db-01 --snapshot examples/demo.json"
Enter
Sleep 2.5s
Type "clear"
Enter
Sleep 300ms
Type "telehound what-can bob --snapshot examples/demo.json"
Enter
Sleep 3s
Type "clear"
Enter
Sleep 300ms
Type "telehound dormant --snapshot examples/demo.json"
Enter
Sleep 3s
Type "clear"
Enter
Sleep 300ms
Type "# interactive explorer"
Enter
Sleep 200ms
Type "timeout 4 telehound ui --snapshot examples/demo.json || true"
Enter
Sleep 5s
