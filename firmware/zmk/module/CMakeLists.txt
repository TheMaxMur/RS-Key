# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

if(CONFIG_RSK_ZMK_TRANSPORT OR CONFIG_RSK_SPLIT_RESYNC)
  zephyr_library()
  zephyr_library_include_directories(${APPLICATION_SOURCE_DIR}/include ${RSK_ABI_INCLUDE})
endif()
if(CONFIG_RSK_ZMK_TRANSPORT)
  if(NOT EXISTS "${RSK_NS_LIB}" OR NOT EXISTS "${RSK_TZ_IMPLIB}")
    message(FATAL_ERROR "Build this board with scripts/build.sh --features zmk")
  endif()
  zephyr_library_sources(src/transport.c src/board.c)
  zephyr_link_libraries(${RSK_NS_LIB} ${RSK_TZ_IMPLIB})
endif()
if(CONFIG_RSK_SPLIT_RESYNC)
  zephyr_library_sources(src/split.c)
endif()
