vcpkg_download_distfile(ARCHIVE
    URLS "https://github.com/Robotweax/transport/archive/fdc6715eb6fd4dab72270f6f66959ffffe71c529.tar.gz"
    FILENAME "robotweax-srt-1.0.2.tar.gz"
    SHA512 7a65858031a4b08aa9fce1b62c9e4c4a3697ed3b499c0ea0225d0569676ff44494bebf8f6a3eb822e99bc04eb1b638d8fdbae5c31eecff8d15291490adaa41ec
)
vcpkg_extract_source_archive(SOURCE_PATH ARCHIVE "${ARCHIVE}")
string(COMPARE EQUAL "${VCPKG_LIBRARY_LINKAGE}" "dynamic" ROBOTWEAX_SHARED)
if(VCPKG_TARGET_IS_WINDOWS AND NOT VCPKG_CROSSCOMPILING)
    # CMake's runtime OpenSSL PQC probe links against the installed libcrypto DLL.
    if(EXISTS "${CURRENT_INSTALLED_DIR}/debug/bin")
        vcpkg_add_to_path(PREPEND "${CURRENT_INSTALLED_DIR}/debug/bin")
    endif()
    if(EXISTS "${CURRENT_INSTALLED_DIR}/bin")
        vcpkg_add_to_path(PREPEND "${CURRENT_INSTALLED_DIR}/bin")
    endif()
endif()
vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DBUILD_SHARED_LIBS=${ROBOTWEAX_SHARED}
        -DROBOTWEAX_SRT_INSTALL_LAYOUT=namespaced
        -DROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT=OFF
        -DROBOTWEAX_SRT_BUILD_TESTS=OFF
        -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF
        -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
        -DROBOTWEAX_SRT_BUILD_EXAMPLES=OFF
        -DROBOTWEAX_SRT_WARNINGS_AS_ERRORS=OFF
        -DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl
        -DROBOTWEAX_SRT_ENABLE_PQC=ON
)
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME RobotweaxSRT CONFIG_PATH lib/cmake/RobotweaxSRT)
vcpkg_fixup_pkgconfig()
vcpkg_copy_pdbs()
file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include" "${CURRENT_PACKAGES_DIR}/debug/share")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
file(INSTALL "${CMAKE_CURRENT_LIST_DIR}/usage" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
