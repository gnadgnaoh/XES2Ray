# Functions for the build scripts of everything that is not Kotlin. They run in the directory of
# their part, next to this file.
. ../versions.env

# Puts the pinned version of a project into src. Nothing in it is ever changed.
#   fetch <repository> <tag> <commit>
fetch() {
    if [ "$(git -C src rev-parse HEAD 2>/dev/null || true)" != "$3" ]; then
        rm -rf src
        git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$2" "$1" src
    fi
    if [ "$(git -C src rev-parse HEAD)" != "$3" ]; then
        echo "$2 of $1 is no longer $3" >&2
        exit 1
    fi
}

# Sets what belongs to an ABI: abi, triple, ndk, tools and clang.
use_abi() {
    abi=$1
    case $abi in
        arm64-v8a)   triple=aarch64-linux-android ;;
        armeabi-v7a) triple=armv7a-linux-androideabi ;;
        x86_64)      triple=x86_64-linux-android ;;
        x86)         triple=i686-linux-android ;;
        host)        return ;;
        *)           echo "unknown ABI: $abi" >&2; exit 2 ;;
    esac
    ndk=$ANDROID_HOME/ndk/$NDK_VERSION
    tools=$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
    clang=$tools/${triple}26-clang
}

# Prints the licence of a part, which has to come with the program: licence <name> <directory>
licence() {
    find "$2" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' \) | sort | while read -r text; do
        printf '@@ %s\n' "$1"
        cat "$text"
        echo
    done
}

# Checks a finished program. Android 15 and newer can run with 16 KB pages, but only on 64-bit phones.
finish() {
    case $abi in *64*)
        if "$tools/llvm-readelf" -lW "$1" | awk '$1 == "LOAD" && $NF != "0x4000" { bad = 1 } END { exit !bad }'; then
            echo "$1 is not aligned to 16 KB pages" >&2
            exit 1
        fi
    esac
    ls -l "$1"
}
