cmake_minimum_required(VERSION 3.22)
project(vat_icon_trace LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT ANDROID)
    message(FATAL_ERROR "Build this project with the Android NDK toolchain.")
endif()
if(NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
    message(FATAL_ERROR "This diagnostic is locked to arm64-v8a.")
endif()

include(FetchContent)
FetchContent_Declare(
    preloader_android
    GIT_REPOSITORY https://github.com/LiteLDev/preloader-android.git
    GIT_TAG 0.2.2
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(preloader_android)

set(MOD_ID "vat_icon_trace")
set(MOD_NAME "Visual Armor Trims Icon Override Test")
set(MOD_AUTHOR "Unofficial diagnostic build")
set(MOD_VERSION "0.6.0")
set(MOD_LIBRARY_NAME "vat_icon_trace")
set(MOD_MINECRAFT_VERSIONS "[\"1.26.71.*\"]")

configure_file(manifest.json.in manifest.json @ONLY)

add_library(${MOD_LIBRARY_NAME} SHARED
    src/main.cpp
    src/TraceMod.cpp
)

target_include_directories(${MOD_LIBRARY_NAME} PRIVATE src)
target_compile_definitions(${MOD_LIBRARY_NAME} PRIVATE _GNU_SOURCE)
target_compile_options(${MOD_LIBRARY_NAME} PRIVATE
    $<$<COMPILE_LANG_AND_ID:CXX,Clang,GNU>:-Wall -Wextra -fvisibility=hidden -fvisibility-inlines-hidden>
)
target_link_options(${MOD_LIBRARY_NAME} PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log REQUIRED)
find_library(dl-lib dl REQUIRED)
target_link_libraries(${MOD_LIBRARY_NAME} PRIVATE preloader ${log-lib} ${dl-lib})

set(PACKAGE_ROOT "${CMAKE_CURRENT_BINARY_DIR}/package")
set(PACKAGE_MOD_DIR "${PACKAGE_ROOT}/${MOD_ID}")
set(PACKAGE_FILE "${CMAKE_CURRENT_BINARY_DIR}/${MOD_ID}-${MOD_VERSION}-${CMAKE_ANDROID_ARCH_ABI}.levipack")

add_custom_target(levi_package
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${PACKAGE_ROOT}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${PACKAGE_MOD_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E copy "$<TARGET_FILE:${MOD_LIBRARY_NAME}>" "${PACKAGE_MOD_DIR}/lib${MOD_LIBRARY_NAME}.so"
    COMMAND "${CMAKE_COMMAND}" -E copy "${CMAKE_CURRENT_BINARY_DIR}/manifest.json" "${PACKAGE_MOD_DIR}/manifest.json"
    COMMAND "${CMAKE_COMMAND}" -E chdir "${PACKAGE_ROOT}" "${CMAKE_COMMAND}" -E tar "cf" "${PACKAGE_FILE}" --format=zip "${MOD_ID}"
    DEPENDS ${MOD_LIBRARY_NAME}
    COMMENT "Packaging ${MOD_NAME} for LeviLauncher"
    VERBATIM
)

message(STATUS "Configured ${MOD_NAME} for ${CMAKE_ANDROID_ARCH_ABI}")
