#!/usr/bin/env groovy
/* beacon_chain
 * Copyright (c) 2019-2026 Status Research & Development GmbH
 * Licensed and distributed under either of
 *   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
 *   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
 * at your option. This file may not be copied, modified, or distributed except according to those terms.
 */
library 'status-jenkins-lib@v1.10.5'

def result = ''

pipeline {
  agent {
    docker {
      label 'linuxcontainer'
      image 'harbor.status.im/infra/ci-build-containers:linux-base-1.0.0'
      args '--volume=/nix:/nix ' +
           '--volume=/etc/nix:/etc/nix '
    }
  }

  parameters {
    choice(
      name: 'VERBOSITY',
      description: 'Value for the V make flag to increase log verbosity',
      choices: [0, 1, 2]
    )
    choice(
      name: 'NIX_TARGET',
      description: 'Flake target to build. "auto" derives it from the job name, pick a target to force it.',
      choices: ['auto', 'beacon_node', 'validator_client', 'ncli_db', 'ncli', 'light_client']
    )
  }

  options {
    disableRestartFromStage()
    timestamps()
    ansiColor('xterm')
    /* This also includes wait time in the queue. */
    timeout(time: 1, unit: 'HOURS')
    /* Limit builds retained. */
    buildDiscarder(logRotator(
      numToKeepStr: '5',
      daysToKeepStr: '30',
    ))
    /* Abort old builds for non-main branches. */
    disableConcurrentBuilds(
      abortPrevious: !isMainBranch()
    )
  }

  environment {
    PLATFORM = 'nix/x86_64'
  }

  stages {
    stage('Submodules') {
      steps {
        sh 'git submodule update --init --recursive'
      }
    }

    stage('Lockfile check') {
      steps { script {
        sh 'nix flake lock --no-update-lock-file'
      } }
    }

    stage('Build') {
      steps { script {
        result = nix.flake(resolveTarget())
      } }
    }

    stage('Runtime check') {
      steps { script {
        def target = resolveTarget()
        /* ncli/ncli_db ship as bare binaries and only implement --help. */
        def flag = (target in ['ncli', 'ncli_db']) ? '--help' : '--version'
        sh "${result}/bin/nimbus_${target} ${flag}"
      } }
    }

    stage('Service check') {
      when {
        expression {
          resolveTarget() in ['beacon_node', 'validator_client']
        }
      }
      steps { script {
        sh 'nix run ".#checks.x86_64-linux.beacon-node.driver"'
      } }
    }

    stage('Nix Cache') {
      steps { script {
        def cache = isNightlyBuild() ? 'public' : 'ci'
        catchError(
          buildResult: 'SUCCESS',
          stageResult: 'UNSTABLE',
          catchInterruptions: false,
          message: 'Nix cache push failed',
        ) {
          nix.pushToAttic(derivations: [result], cache: cache)
        }
      } }
    }
  }

  post {
    success { script {
      if (utils.isPRBuild()) { github.notifyPR(true, uploadLog: true) }
    } }
    failure { script {
      if (utils.isPRBuild()) { github.notifyPR(false, uploadLog: true) }
    } }
    cleanup {
      cleanWs(
        disableDeferredWipeout: true,
        deleteDirs: true
      )
      dir("${env.WORKSPACE}@tmp") { deleteDir() }
    }
  }
}

def isMainBranch() {
  return ['stable', 'testing', 'unstable'].contains(env.BRANCH_NAME)
}

def isNightlyBuild() {
  return env.JOB_NAME.toLowerCase().contains('nightly')
}

def resolveTarget() {
  return (params.NIX_TARGET in [null, '', 'auto']) ? nixTarget() : params.NIX_TARGET
}

def nixTarget() {
  /* Dev CI is multibranch (BRANCH_NAME set) and only ever builds the beacon node.*/
  if (env.BRANCH_NAME) {
    return 'beacon_node'
  }

  def job = env.JOB_NAME.toLowerCase()
  if (job.contains('ncli-db')) {
    return 'ncli_db'
  }

  if (job.contains('ncli')) {
    return 'ncli'
  }

  if (job.contains('validator-client')) {
    return 'validator_client'
  }

  if (job.contains('light-client')) {
    return 'light_client'
  }

  return 'beacon_node'
}
