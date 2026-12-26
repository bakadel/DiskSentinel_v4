这是什么：DiskSentinel - 磁盘监护，监视文件 CREATE/MODIFY/DELETE/RENAME、查占用进程、Restart Manager。

怎么运行：.NET/Windows 环境、管理员权限、Main.cs 编译/运行方式。

已知限制：ETW 尚未实现、会跳过 Windows/Defender/pycache 等目录、GuessProcess 是启发式。

版权/致谢：MIT license、你自己的作者名、我之前在用的时候自签名了（看着好看，没考虑开源
