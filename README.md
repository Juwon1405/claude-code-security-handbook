# 터미널에서 시작하는 보안 분석 — Claude Code 실무 핸드북

이 책의 실습 파일과 합성 로그 생성기를 내려받을 수 있습니다.

1. [실습 ZIP 내려받기](https://github.com/Juwon1405/claude-code-security-handbook/releases/download/v2.0/handbook-lab-files-v2.0.zip)를 눌러 `handbook-lab-files-v2.0.zip`을 받으세요.
2. **macOS**에서는 ZIP 맨 위의 `README.md`나 [처음 설치하기](lab/README.md#처음-설치하기)를 따라 하세요. **Windows**에서는 먼저 책의 부록 D를 펼치세요. ZIP은 Windows에서 내려받고, 본문 실습은 WSL2의 Ubuntu 터미널에서 진행합니다.
3. 실습 폴더에서 배포 파일을 검사하세요. 목록의 모든 파일에 `OK`가 표시되면 3장의 합성 자료를 생성할 준비가 됐습니다. [파일 확인과 데이터 생성](lab/README.md#파일-확인과-데이터-생성)

## 1장에서 실습 폴더를 미리 만들어야 하나요?

1장의 `claude --version`은 어느 폴더에서나 실행할 수 있습니다. 실습 폴더는 ZIP을 풀 때 준비하면 됩니다.

macOS에서 설치 중 `mkdir`가 `File exists`를 표시하면 터미널에서 `ls -la ~/handbook-lab`으로 내용을 먼저 확인하세요.

- `README.md`와 `SHA256SUMS.txt`가 이미 있으면 그 폴더의 ‘파일 확인과 데이터 생성’ 단계부터 진행하세요. 이미 `evidence/`와 `lab-manifest.txt`를 만들었다면 3장의 대조표로 결과를 확인하세요.
- 목록에 `.`과 `..`만 보이는 빈 폴더라면 `unzip -n ~/Downloads/handbook-lab-files-v2.0.zip -d ~/handbook-lab`으로 압축을 풀고 파일 검사를 이어가세요.
- 다른 파일이 있으면 그 폴더를 따로 보관한 뒤 새 실습 폴더를 준비하세요.

## 3장에서는 몇 개의 파일이 만들어지나요?

생성 목록에는 **분석 자료 8개와 실습 보조 파일 4개**가 나옵니다. 기본 자료는 `evidence/` 바로 아래의 로그와 분석 파일입니다. 보조 파일은 9장에서 사용하는 `evidence/untrusted-sample/` 안의 파일 3개와, 훅의 실행 흔적을 남기는 `derived/marker.txt`입니다. 파일별 행 수와 바이트 수, 해시는 [생성 데이터 대조표](lab/README.md#생성-데이터-대조표)와 생성기가 남긴 `lab-manifest.txt`에서 확인하세요.

책이나 실습에서 오류를 발견하면 [정정 제보(Issues)](https://github.com/Juwon1405/claude-code-security-handbook/issues)에 해당 장과 절, 확인한 내용을 남겨 주세요. 예시가 필요하면 합성 자료를 사용해 주세요.

[실습 자료 이용 및 공유 안내](lab/README.md#사용과-공유)
