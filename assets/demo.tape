# VHS tape — gera o GIF de demonstração.
# Requer: vhs (https://github.com/charmbracelet/vhs). Rode:  vhs assets/demo.tape
# Prefira um modo/dados fictícios (--demo, --help, etc.) para não expor dados reais.

Output assets/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1240
Set Height 650
Set Padding 24
Set TypingSpeed 55ms
Set Theme { "name": "alive-matrix", "background": "#0a0d0a", "foreground": "#c8e6c9", "black": "#0a0d0a", "red": "#ff5f5f", "green": "#39ff14", "yellow": "#f4f465", "blue": "#5fafff", "magenta": "#d787ff", "cyan": "#5fffd7", "white": "#e8f5e9", "brightBlack": "#5c6d5c", "brightRed": "#ff8787", "brightGreen": "#8bff6b", "brightYellow": "#ffff87", "brightBlue": "#87d7ff", "brightMagenta": "#ffafff", "brightCyan": "#afffff", "brightWhite": "#ffffff", "cursor": "#39ff14", "selection": "#1f3d1f" }

# Prepara o ambiente sem aparecer no GIF (ajuste o PATH/venv se este projeto precisar).
Hide
Type "clear"
Enter
Type "cd /Users/macbookprom416ram512ssd/Developer/devberodc/pi-recon"
Enter
Type "source .venv/bin/activate"
Enter
Type "PS1='$ '"
Enter
Type "clear"
Enter
Show

Sleep 800ms
Type "langhost --demo"     # >>> AJUSTE AQUI: o comando real deste projeto
Sleep 700ms
Enter
Sleep 6s                       # >>> AJUSTE AQUI: tempo p/ a saída aparecer (ajuste ao tamanho do output)

Type "# use com responsabilidade ;)"   # >>> AJUSTE AQUI (opcional): frase final
Sleep 2s
