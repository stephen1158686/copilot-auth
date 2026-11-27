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

导出本机 Copilot 当前选中账号的钥匙串令牌，在网页的 Bash 输入框运行：

```sh
bash "../export-copilot-token-stdout.sh"
```

该 macOS 脚本不需要 PowerShell。它读取 `COPILOT_HOME`（默认 `~/.copilot`）中的
`config.json`，只查询 `copilot-cli` 服务下对应 `host:login` 的钥匙串条目。
先运行 `bash "../export-copilot-token-stdout.sh" --check-only` 可以检查选中账号，不读取令牌。
导出文件保存在项目 `exports/<账号>-<时间>-<随机值>/`，目录权限为 700，文件为 600；
也可用 `--output-root "/目标目录"` 指定位置。与原 Windows 脚本一样，标准输出会显示令牌。
请在 Mac 自己的终端启动网页服务，按系统钥匙串提示允许访问；令牌导入完成后删除明文文件。
目标电脑可以运行 `copilot login --with-token < copilot-token.txt` 导入。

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
