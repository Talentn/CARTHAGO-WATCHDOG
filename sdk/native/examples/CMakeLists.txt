# The two native examples: a game client in C99 and a dedicated server in C++11.
#
#   cargo build --release -p carthago-sentinel -p carthago-gameserver     (in client/)
#   cmake -S sdk/native/examples -B build -DCARTHAGO_LIB_DIR=<client/target/release>
#   cmake --build build
#
# CARTHAGO_LIB_DIR holds the two libraries: carthago_sentinel.dll and carthago_gameserver.dll
# with their import libraries (*.dll.lib) on Windows, libcarthago_sentinel.so and
# libcarthago_gameserver.so on Linux.
cmake_minimum_required(VERSION 3.20)
project(carthago_examples C CXX)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CARTHAGO_LIB_DIR "" CACHE PATH "Directory with the carthago_sentinel and carthago_gameserver libraries")
if(NOT CARTHAGO_LIB_DIR)
  message(FATAL_ERROR "Set -DCARTHAGO_LIB_DIR=<cargo target dir>/<profile>")
endif()

foreach(lib carthago_sentinel carthago_gameserver)
  add_library(${lib} SHARED IMPORTED)
  set_target_properties(${lib} PROPERTIES INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/../include")
  if(WIN32)
    set_target_properties(${lib} PROPERTIES
      IMPORTED_LOCATION "${CARTHAGO_LIB_DIR}/${lib}.dll"
      IMPORTED_IMPLIB "${CARTHAGO_LIB_DIR}/${lib}.dll.lib")
  else()
    set_target_properties(${lib} PROPERTIES IMPORTED_LOCATION "${CARTHAGO_LIB_DIR}/lib${lib}.so")
  endif()
endforeach()

add_executable(carthago-example-client client.c)
target_link_libraries(carthago-example-client PRIVATE carthago_sentinel)
add_executable(carthago-example-gameserver gameserver.cpp)
target_link_libraries(carthago-example-gameserver PRIVATE carthago_gameserver)
if(NOT WIN32)
  find_package(Threads REQUIRED)
  target_link_libraries(carthago-example-gameserver PRIVATE Threads::Threads)
endif()

if(MSVC)
  add_compile_options(/W4)
  target_compile_options(carthago-example-gameserver PRIVATE /permissive-)
else()
  add_compile_options(-Wall -Wextra -pedantic)
endif()
if(WIN32)
  foreach(lib carthago_sentinel carthago_gameserver)
    add_custom_command(TARGET carthago-example-client POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CARTHAGO_LIB_DIR}/${lib}.dll" "$<TARGET_FILE_DIR:carthago-example-client>")
  endforeach()
endif()
