# SPDX-License-Identifier: MIT
function(robotweax_srt_use_relative_rpath result)
    set(${result} OFF PARENT_SCOPE)
    # A caller may explicitly request no install RPATH with -DCMAKE_INSTALL_RPATH=.
    if(NOT BUILD_SHARED_LIBS OR NOT UNIX OR CMAKE_SKIP_RPATH
            OR CMAKE_SKIP_INSTALL_RPATH OR DEFINED CMAKE_INSTALL_RPATH
            OR ROBOTWEAX_SRT_INSTALL_RELATIVE_RPATH STREQUAL "OFF")
        return()
    endif()
    if(ROBOTWEAX_SRT_INSTALL_RELATIVE_RPATH STREQUAL "AUTO")
        cmake_path(NORMAL_PATH CMAKE_INSTALL_PREFIX OUTPUT_VARIABLE prefix)
        string(REGEX REPLACE "/+$" "" prefix "${prefix}")
        if(prefix STREQUAL "/usr" OR
                (CMAKE_SYSTEM_NAME STREQUAL "FreeBSD" AND prefix STREQUAL "/usr/local"))
            return()
        endif()
    endif()
    set(${result} ON PARENT_SCOPE)
endfunction()
