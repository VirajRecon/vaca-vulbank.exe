#ifndef HTTP_CLIENT_H
#define HTTP_CLIENT_H
#include <windows.h>

// Make an HTTP request to the local API server (127.0.0.1:47823)
// Routes through configured proxy when enabled
// Returns the JSON response body
BOOL HttpClientRequest(const char* method, const char* path, const char* body, char* response, int respSize);

#endif
