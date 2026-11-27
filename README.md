# Copilot 本地授权

## macOS

在终端进入项目根目录。安装 Python 3.8 或更高版本后，运行以下命令即可打开本机网页。

```sh
python3 app.py --open
```

使用「登录本机 Copilot CLI」需要终端能找到 `copilot` 命令。使用 Homebrew 时可运行 `brew install --cask copilot-cli`。[GitHub 安装文档](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli)

网页的「Bash 脚本」输入框从项目的 `exports/` 目录运行。可以输入 `pwd` 查看位置。如果你把自己的 Bash 导出脚本命名为 `export.sh` 并放到项目根目录，输入：

```sh
bash "../export.sh"
```

如果使用「GitHub App 导出文件」，先将 GitHub App 的回调地址设置为 `http://127.0.0.1:4936/callback`。运行以下命令，输入该应用的 Client ID，并按钥匙串提示输入 Client secret。完成后重新启动网页服务即可授权并导出。

```sh
python3 app.py --configure-app
```

## Windows

双击 `start.cmd` 打开网页。导出框执行 CMD 命令，工作目录同样是 `exports`。放在项目根目录的本机 PowerShell 脚本可以用相对路径调用：

```cmd
set "PSModulePath="
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "..\export-copilot-token-stdout.ps1"
```
