#ifndef API_H
#define API_H

void HandleApiRequest(const char* method, const char* path,
    const char* request, char* response, int respSize);

#endif