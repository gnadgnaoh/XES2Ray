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

# Builds a Rust program for the ABI into out/<abi>, with the licences of everything that is in it:
#   rust <program>
# What comes from the compiler is in $made.
rust() {
    out=$PWD/out/$abi/$1
    mkdir -p "out/$abi"
    crates=${CARGO_HOME:-$HOME/.cargo}/registry/src
    if [ "$abi" = host ]; then
        cargo build --release --locked
        made=target/release/$1
        strip -o "$out" "$made"
        ls -l "$out"
        return
    fi
    # Rust has another name for one of them.
    target=$(echo "$triple" | sed s/armv7a/armv7/)
    variable=$(echo "$target" | tr - _)
    linker=CARGO_TARGET_$(echo "$variable" | tr a-z A-Z)_LINKER
    env "$linker=$clang" "CC_$variable=$clang" "AR_$variable=$tools/llvm-ar" \
        RUSTFLAGS="--remap-path-prefix=$crates/=" cargo build --release --locked --target "$target"
    made=target/$target/release/$1
    "$tools/llvm-strip" -o "$out" "$made"
    {
        printf '@@ Rust\n'
        cat "$(rustc --print sysroot)/share/doc/rust/licenses/Apache-2.0.txt"
        cargo tree --target "$target" --edges normal,no-proc-macro --prefix none --format '{p}' | sort -u |
            while read -r name version _; do
                for source in "$crates"/*/"$name-${version#v}"; do
                    [ ! -d "$source" ] || licence "$name" "$source"
                done
            done
    } > "out/$abi/licences.txt"
    finish "$out"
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
