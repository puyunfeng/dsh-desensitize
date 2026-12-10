# 构建并打包插件。
#
# just run                              # -> ../local-dsh-desensitize
# just run local-dsh-desensitize_tmp    # -> ../local-dsh-desensitize_tmp
# just run /tmp/dsh-pack                # 绝对路径也可
[doc('构建并打包插件：just run [folder]')]
run folder="local-dsh-desensitize":
    #!/usr/bin/env bash
    set -euo pipefail
    dir={{ quote(folder) }}
    if [[ -z "$dir" ]]; then
        echo 'error: destination folder must not be empty' >&2
        exit 2
    fi
    case "$dir" in
        /*) target="$dir" ;;
        *) target="../$dir" ;;
    esac
    if [[ -e "$target" && ! -d "$target" ]]; then
        echo "error: $target exists but is not a directory" >&2
        exit 2
    fi
    mkdir -p "$target"
    npm run build
    npm pack --pack-destination "$target"
    echo "packed into $target"
