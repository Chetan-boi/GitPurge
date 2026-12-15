<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
    <img src="assets/banner.png" alt="GitPurge: real-time secret detection for VS Code" width="720">
  </picture>
</p>

<h1 align="center">GitPurge</h1>

[![VS Code Marketplace](https://img.shields.io/badge/VS_Code-Marketplace-007ACC?style=flat-square&logo=visual-studio-code&logoColor=white)](https://marketplace.visualstudio.com/items?itemName=Chetan-boi.gitpurge-vscode)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square)](LICENSE)

![GitPurge flagging a hardcoded API key](assets/demo.gif)

## What it does

GitPurge scans your codebase and the file you're working on as you type and reports suspected secrets as editor diagnostics.

When you run a full workspace scan, it uses `git ls-files` under the hood so your `.gitignored` stuff are ignored.

## Usage

It automatically starts working as soon as you install the extension and open a file. 

To check more than one file on command, use (`Cmd+Shift+P` / `Ctrl+Shift+P`) and run:

| Command | Description |
| :--- | :--- |
| `GitPurge: Scan Active File` | Scan the file in the active editor |
| `GitPurge: Scan Workspace` | Scan every tracked file in the workspace |
| `GitPurge: Show Findings` | Pick a finding from a list and jump to it |


## Command line and pre-commit

There's also a Python version you can run in the terminal. It needs Python 3.10+.

```sh
git clone https://github.com/chetan-boi/GitPurge && cd GitPurge
pip install .

gitpurge src/        # scan a folder
gitpurge --staged    # check what you're about to commit
```

Want it to stop commits that have a key in them? Add this to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/chetan-boi/GitPurge
    rev: main
    hooks:
      - id: gitpurge
```

## License

Apache 2.0. See [LICENSE](LICENSE).
