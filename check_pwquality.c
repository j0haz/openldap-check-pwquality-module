/*
    check_pwquality - password policy module for OpenLDAP using libpwquality

    Copyright (C) 2021 Istvan Sarandi <istvan.sarandi@gmail.com>

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.

    Modified by Johan Zenk <johanzenk@protonmail.com> - 01 Jun 2026
 */
#include <string.h>
#include <portable.h>
#include <slap.h>
#include <pwquality.h>
#include <syslog.h>

#define FAIL 1
#define SUCCESS 0

int check_password(const char *pPasswd, char **ppErrStr, const Entry *pEntry)
{      
    if (!pEntry || !pPasswd) {
        return FAIL;
    }

    // Get username from entry attributes (not DN)
    const char *username = NULL;
    Attribute *a = attr_find(pEntry->e_attrs, "uid");

    if (!a || !a->a_vals || !a->a_vals[0].bv_val) {
        a = attr_find(pEntry->e_attrs, "cn"); // set
    }
    if (a && a->a_vals && a->a_vals[0].bv_val) {
        username = a->a_vals[0].bv_val; // get
    }

    // Initialize pwquality
    pwquality_settings_t *pwq = pwquality_default_settings();
    if (!pwq) {
        syslog(LOG_ERR, "[check_pwquality.so]: pwquality_default_settings failed\n");
        return FAIL;
    }

    // Load config
    void *auxerror = NULL;
    int rv = pwquality_read_config(pwq, CONFIG_PATH, &auxerror);
    if (rv != 0) {
        const char *err = pwquality_strerror(NULL, 0, rv, auxerror);
        syslog(LOG_ERR, "[check_pwquality.so]: Config error: %s\n", err);
        if (auxerror) free(auxerror);
        pwquality_free_settings(pwq);
        return FAIL;
    }

    // Check password
    rv = pwquality_check(pwq, pPasswd, NULL, username, &auxerror);
    pwquality_free_settings(pwq);

    if (rv >= 0) {
        return SUCCESS;  // Accept
    }

    // Build error message
    char buf[PWQ_MAX_ERROR_MESSAGE_LEN + 1];
    const char *errstr = pwquality_strerror(buf, sizeof(buf), rv, auxerror);
    const char *prefix = "[check_pwquality.so]: The password is too weak: ";
    
    // allocate error message
    *ppErrStr = malloc(strlen(prefix) + strlen(errstr) + 1);
    if (!*ppErrStr) {
        syslog(LOG_ERR, "[check_pwquality.so]: malloc failed\n");
        if (auxerror) free(auxerror);
        return FAIL;
    }

    // populate error message
    snprintf(*ppErrStr, strlen(prefix) + strlen(errstr) + 1, "%s%s", prefix, errstr);
    if (auxerror) free(auxerror);
    return FAIL;  // Reject
}