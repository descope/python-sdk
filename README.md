# Repository Coverage

[Full report](https://htmlpreview.github.io/?https://github.com/descope/python-sdk/blob/python-coverage-comment-action-data/htmlcov/index.html)

| Name                                                    |    Stmts |     Miss |   Cover |   Missing |
|-------------------------------------------------------- | -------: | -------: | ------: | --------: |
| descope/\_auth\_base.py                                 |      297 |        1 |     99% |       218 |
| descope/\_authmethod\_base.py                           |       13 |        1 |     92% |        15 |
| descope/\_client\_base.py                               |       97 |        3 |     97% |49, 150, 200 |
| descope/\_http\_base.py                                 |       11 |        1 |     91% |         8 |
| descope/auth.py                                         |      103 |        3 |     97% |102, 153, 189 |
| descope/auth\_async.py                                  |      132 |        2 |     98% |  170, 205 |
| descope/authmethod/\_enchantedlink\_base.py             |       64 |        7 |     89% |74, 103, 105, 107, 127, 129, 131 |
| descope/authmethod/\_magiclink\_base.py                 |       61 |        7 |     89% |74, 103, 105, 107, 127, 129, 131 |
| descope/authmethod/\_otp\_base.py                       |       64 |        7 |     89% |60, 97, 99, 101, 124, 126, 128 |
| descope/authmethod/enchantedlink.py                     |       79 |        2 |     97% |    58, 80 |
| descope/authmethod/enchantedlink\_async.py              |       78 |        2 |     97% |    63, 86 |
| descope/authmethod/magiclink.py                         |       53 |        1 |     98% |        46 |
| descope/authmethod/magiclink\_async.py                  |       51 |        1 |     98% |        50 |
| descope/authmethod/password.py                          |       49 |        1 |     98% |       119 |
| descope/authmethod/password\_async.py                   |       43 |        1 |     98% |        62 |
| descope/descope\_client.py                              |      130 |        3 |     98% |   129-131 |
| descope/descope\_client\_async.py                       |      160 |        1 |     99% |       209 |
| descope/jwt\_common.py                                  |       57 |        4 |     93% |37-39, 106 |
| descope/management/\_lists\_base.py                     |       43 |        1 |     98% |        20 |
| descope/management/\_outbound\_application\_base.py     |       60 |        4 |     93% |96, 100, 102, 104 |
| descope/management/\_sso\_settings\_base.py             |      124 |        1 |     99% |         7 |
| descope/management/\_third\_party\_application\_base.py |       28 |        4 |     86% |34, 36, 38, 40 |
| descope/management/\_user\_base.py                      |      200 |       12 |     94% |38, 126-131, 197, 257, 307, 309, 311 |
| descope/management/audit.py                             |       49 |       11 |     78% |75, 77, 79, 81, 83, 85, 87, 89, 91, 93, 95 |
| descope/management/audit\_async.py                      |       49 |       11 |     78% |77, 79, 81, 83, 85, 87, 89, 91, 93, 95, 97 |
| descope/management/common.py                            |      559 |        1 |     99% |        86 |
| descope/management/group.py                             |       24 |        2 |     92% |  104, 154 |
| descope/management/group\_async.py                      |       25 |        2 |     92% |  108, 158 |
| descope/management/outbound\_application.py             |      117 |        1 |     99% |       626 |
| descope/management/outbound\_application\_async.py      |      119 |        1 |     99% |       626 |
| descope/management/role.py                              |       47 |        1 |     98% |       321 |
| descope/management/role\_async.py                       |       47 |        1 |     98% |       323 |
| descope/management/user.py                              |      329 |        4 |     99% |831, 1207, 1209, 1211 |
| descope/management/user\_async.py                       |      330 |        4 |     99% |836, 1212, 1214, 1216 |
|                                               **TOTAL** | **7100** |  **109** | **98%** |           |

78 files skipped due to complete coverage.


## Setup coverage badge

Below are examples of the badges you can use in your main branch `README` file.

### Direct image

[![Coverage badge](https://raw.githubusercontent.com/descope/python-sdk/python-coverage-comment-action-data/badge.svg)](https://htmlpreview.github.io/?https://github.com/descope/python-sdk/blob/python-coverage-comment-action-data/htmlcov/index.html)

This is the one to use if your repository is private or if you don't want to customize anything.

### [Shields.io](https://shields.io) Json Endpoint

[![Coverage badge](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/descope/python-sdk/python-coverage-comment-action-data/endpoint.json)](https://htmlpreview.github.io/?https://github.com/descope/python-sdk/blob/python-coverage-comment-action-data/htmlcov/index.html)

Using this one will allow you to [customize](https://shields.io/endpoint) the look of your badge.
It won't work with private repositories. It won't be refreshed more than once per five minutes.

### [Shields.io](https://shields.io) Dynamic Badge

[![Coverage badge](https://img.shields.io/badge/dynamic/json?color=brightgreen&label=coverage&query=%24.message&url=https%3A%2F%2Fraw.githubusercontent.com%2Fdescope%2Fpython-sdk%2Fpython-coverage-comment-action-data%2Fendpoint.json)](https://htmlpreview.github.io/?https://github.com/descope/python-sdk/blob/python-coverage-comment-action-data/htmlcov/index.html)

This one will always be the same color. It won't work for private repos. I'm not even sure why we included it.

## What is that?

This branch is part of the
[python-coverage-comment-action](https://github.com/marketplace/actions/python-coverage-comment)
GitHub Action. All the files in this branch are automatically generated and may be
overwritten at any moment.