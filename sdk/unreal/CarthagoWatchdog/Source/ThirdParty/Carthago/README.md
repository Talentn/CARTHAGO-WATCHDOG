Put the SDK here before building the plugin. Nothing in this folder is in the repository.

    include/carthago_sentinel.h
    include/carthago_gameserver.h
    include/carthago_gameserver.hpp        from sdk/native/include
    Win64/carthago_sentinel.dll            cargo build --release -p carthago-sentinel
    Win64/carthago_sentinel.dll.lib
    Win64/carthago_gameserver.dll          cargo build --release -p carthago-gameserver
    Win64/carthago_gameserver.dll.lib
    Linux/libcarthago_gameserver.so        the same, built on Linux, for Linux dedicated servers
