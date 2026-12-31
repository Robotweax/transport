# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.20)
project(t07_installed_consumer LANGUAGES CXX)
find_package(RobotweaxTransport CONFIG REQUIRED PATHS "${T07_PREFIX}" NO_DEFAULT_PATH)

# Use the shipped bridge source without changing the production executable.
set(bridge "${CMAKE_CURRENT_LIST_DIR}/../../../examples/srt_udp_bridge.cpp")
set_source_files_properties("${bridge}" PROPERTIES COMPILE_DEFINITIONS "main=t07_bridge")
add_executable(t07 probe.cpp "${bridge}")
target_compile_features(t07 PRIVATE cxx_std_20)
target_link_libraries(t07 PRIVATE RobotweaxTransport::srt ${CMAKE_DL_LIBS})
if(WIN32)
    target_link_libraries(t07 PRIVATE ws2_32)
endif()
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/paths-$<CONFIG>.txt"
    CONTENT "$<TARGET_FILE:t07>\n$<TARGET_FILE:RobotweaxSRT::srt>\n")
