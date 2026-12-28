package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// HandleShell prints a completion script or an eval-ready shell command.
func HandleShell(command, shell string) error {
	return HandleShellForBinary(BinaryName(), command, shell, serverCompletionCommands)
}

const serverCompletionCommands = "--help --version --status --mode --config --data --cache --log --backup --pid --address --port --baseurl --daemon --debug --color --lang --service --maintenance --update --shell"

// HandleShellForBinary prints completion output for a binary and its commands.
func HandleShellForBinary(binaryName, command, shell, commands string) error {
	return handleShellForBinary(os.Stdout, binaryName, command, shell, commands)
}

func handleShellForBinary(stdout io.Writer, binaryName, command, shell, commands string) error {
	if command == "help" || command == "--help" || command == "-h" {
		return writeCommandOutput(stdout, shellHelp(), "write shell help")
	}
	if shell == "" {
		shell = detectedShell()
	}
	shell = strings.ToLower(shell)
	if command != "completions" && command != "init" {
		return NewUsageError(fmt.Errorf("unknown shell command: %s", command))
	}
	if command == "init" {
		var output string
		switch shell {
		case "bash", "zsh":
			output = fmt.Sprintf("source <(%s --shell completions %s)\n", shellQuote(binaryName), shell)
		case "fish":
			output = fmt.Sprintf("%s --shell completions fish | source\n", shellQuote(binaryName))
		case "powershell", "pwsh":
			output = fmt.Sprintf("Invoke-Expression (& %s --shell completions %s)\n", shellQuote(binaryName), shell)
		case "sh", "dash", "ksh":
			output = fmt.Sprintf("eval \"$(%s --shell completions %s)\"\n", shellQuote(binaryName), shell)
		default:
			return NewUsageError(fmt.Errorf("unsupported shell %q", shell))
		}
		return writeCommandOutput(stdout, output, "write shell init command")
	}
	script, err := completionScriptFor(binaryName, commands, shell)
	if err != nil {
		return NewUsageError(err)
	}
	return writeCommandOutput(stdout, script, "write shell completions")
}

func detectedShell() string {
	return strings.ToLower(filepath.Base(os.Getenv("SHELL")))
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func completionScript(shell string) (string, error) {
	return completionScriptFor(BinaryName(), serverCompletionCommands, shell)
}

func completionScriptFor(name, commands, shell string) (string, error) {
	switch shell {
	case "bash":
		return fmt.Sprintf("_%s_complete() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n  COMPREPLY=( $(compgen -W '%s completions init help' -- \"$cur\") )\n}\ncomplete -F _%s_complete %s\n", name, commands, name, name), nil
	case "zsh":
		return fmt.Sprintf("#compdef %s\n_arguments '*: :((%s completions init help))'\n", name, commands), nil
	case "fish":
		return fmt.Sprintf("complete -c %s -f -a '%s completions init help'\n", name, commands), nil
	case "sh", "dash", "ksh":
		return fmt.Sprintf("%s_complete() {\n  COMPREPLY=()\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n  COMPREPLY=( $(compgen -W '%s completions init help' -- \"$cur\") )\n}\ncomplete -F %s_complete %s\n", name, commands, name, name), nil
	case "powershell", "pwsh":
		return fmt.Sprintf("Register-ArgumentCompleter -CommandName %s -ScriptBlock { param($wordToComplete) '%s completions init help' -split ' ' | Where-Object { $_ -like \"$wordToComplete*\" } }\n", name, commands), nil
	default:
		return "", fmt.Errorf("unsupported shell %q (supported: bash, zsh, fish, sh, dash, ksh, powershell, pwsh)", shell)
	}
}

func shellHelp() string {
	return fmt.Sprintf(`Shell integration commands:

completions [SHELL]                   - Print shell completion script
                                        Auto-detects shell if SHELL omitted
                                        Supported: bash, zsh, fish, sh, dash, ksh, powershell, pwsh
init [SHELL]                          - Print shell init command for eval
                                        Auto-detects shell if SHELL omitted

Usage:
  eval "$(%s --shell init)"
  %s --shell completions bash > ~/.local/share/bash-completion/completions/%s
Exit Codes: 0 success, 1 general error, 2 usage, 74 I/O
`, BinaryName(), BinaryName(), BinaryName())
}
