cmake_minimum_required(VERSION 3.20)
project(DoHProxy)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LDNS REQUIRED ldns)

file(GLOB_RECURSE SOURCES "src/*.cpp")

add_executable(DoHProxy ${SOURCES})

target_include_directories(DoHProxy
    PRIVATE
    ${LDNS_INCLUDE_DIRS}
    src/
)

target_link_libraries(DoHProxy
    PRIVATE
    CURL::libcurl
    OpenSSL::SSL
    OpenSSL::Crypto
    ${LDNS_LIBRARIES}
    ws2_32
    iphlpapi
    crypt32
)

target_compile_options(DoHProxy PRIVATE -Wall -Wextra)
