#!/bin/sh
# Run the native croton-mcp build in this directory over the client's stdio,
# with the owner's existing configuration file and nothing else.
set -eu

if [ "$#" -ne 2 ] || [ "$1" != "--config" ]; then
	echo "croton-mcp: usage: croton-mcp --config <absolute path>" >&2
	exit 64
fi
case "$2" in
/*) ;;
*)
	echo "croton-mcp: choose an existing Croton configuration file by absolute path" >&2
	exit 64
	;;
esac
if [ ! -f "$2" ]; then
	echo "croton-mcp: choose an existing Croton configuration file by absolute path" >&2
	exit 66
fi

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
*)
	echo "croton-mcp: unsupported operating system" >&2
	exit 69
	;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*)
	echo "croton-mcp: unsupported CPU" >&2
	exit 69
	;;
esac

case "$0" in
*/*) ;;
*)
	echo "croton-mcp: run the launcher by its path in the bundle" >&2
	exit 64
	;;
esac
exec "${0%/*}/croton-mcp-$os-$arch" --config "$2"
