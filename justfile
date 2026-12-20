build:
    zig build -Doptimize=ReleaseSmall

run *args:
    zig build run -- {{args}}
