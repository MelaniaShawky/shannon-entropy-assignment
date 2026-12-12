#include "detector.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>

/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */

// double shannon_entropy(const uint8_t *buf, size_t len)
// {
//     (void)buf; (void)len;
//     return 0.0;
// }
double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
    {
        freq[buf[i]]++;
    }

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / len;

            entropy -= p * log2(p);
        }
    }

    return entropy;
}

// int looks_encrypted(const char *path, double threshold)
// {
//     (void)path; (void)threshold;
//     return -1;
// }
int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) != 0)
        return -1;

    if (!S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);

    if (fd == -1)
        return -1;

    struct stat file_stat;

    if (fstat(fd, &file_stat) != 0 || !S_ISREG(file_stat.st_mode))
    {
        close(fd);
        return -1;
    }

    uint8_t buffer[1024 * 1024];
    size_t total = 0;

    while (total < sizeof(buffer))
    {
        ssize_t n = read(fd, buffer + total, sizeof(buffer) - total);

        if (n < 0)
        {
            if (errno == EINTR)
                continue;

            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    if (close(fd) != 0)
        return -1;

    if (total == 0)
        return 0;

    double entropy = shannon_entropy(buffer, total);

    return (entropy >= threshold) ? 1 : 0;
}

// size_t scan_dir(const char *dir, double threshold,
//                 char **flagged, size_t max)
// {
//     (void)dir; (void)threshold; (void)flagged; (void)max;
//     return 0;
// }
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

   int dir_fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

       if (dir_fd == -1)
         return 0;

        DIR *dp = fdopendir(dir_fd);

           if (dp == NULL)
            {
                 close(dir_fd);
                 return 0;
            }
    size_t count = 0;

    struct dirent *entry;

    while ((entry = readdir(dp)) != NULL && count < max)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);

        int slash = (dir_len > 0 && dir[dir_len - 1] != '/');

        if (dir_len > SIZE_MAX - name_len - (size_t)slash - 1)
            continue;

        size_t path_len = dir_len + name_len + slash + 1;

        char *path = malloc(path_len);

        if (path == NULL)
            continue;

        snprintf(path, path_len, "%s%s%s",
                 dir, slash ? "/" : "", entry->d_name);

        if (looks_encrypted(path, threshold) == 1)
        {
            flagged[count] = path;
            count++;
        }
        else
        {
            free(path);
        }
    }

    closedir(dp);

    return count;
}