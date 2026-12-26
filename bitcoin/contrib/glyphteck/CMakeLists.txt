# Copyright (c) 2026 Glyphteck Corp
# Distributed under the MIT software license, see the accompanying file COPYING.
include(GNUInstallDirs)

# Install an opt-in profile. Never change an existing node's configuration.
install(FILES l1.conf DESTINATION ${CMAKE_INSTALL_DATADIR}/bitcoin/examples COMPONENT bitcoind)

# The normal Core build has no dependency on Node.js, Rust or a research node.
if(TARGET Python3::Interpreter AND ENABLE_WALLET)
  add_custom_target(check-glyphteck-l1
    COMMAND ${CMAKE_COMMAND} -E env --unset=BITCOIN_CMD
      "BITCOIND=$<TARGET_FILE:bitcoind>"
      "PYTHONPATH=${PROJECT_SOURCE_DIR}/test/functional"
      "$<TARGET_FILE:Python3::Interpreter>" -B "${CMAKE_CURRENT_SOURCE_DIR}/l1.py"
      "--configfile=${PROJECT_BINARY_DIR}/test/config.ini"
    DEPENDS bitcoind
    COMMENT "Send a local SDK payment to a Core wallet and check recovery on disconnected regtest"
    USES_TERMINAL VERBATIM
  )
endif()

if(CMAKE_HOST_WIN32)
  set(path_separator ";")
else()
  set(path_separator ":")
endif()
add_custom_target(check-glyphteck-stock
  COMMAND ${CMAKE_COMMAND} -E env "PATH=$<TARGET_FILE_DIR:bitcoind>${path_separator}$ENV{PATH}"
    cargo run --locked --release --manifest-path reader/Cargo.toml --package glyphteck-bitcoin-reader
    -- fixtures/regtest.json
  WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}/.."
  DEPENDS bitcoind
  COMMENT "Replay the public payment round through this Core build on disconnected regtest"
  USES_TERMINAL VERBATIM
)
