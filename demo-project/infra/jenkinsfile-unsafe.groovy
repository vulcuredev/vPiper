pipeline {
  stages {
    stage('Build') {
      steps {
        sh 'make build'
        withCredentials([usernamePassword(credentialsId: 'my-creds', passwordVariable: 'PASS', usernameVariable: 'USER')]) {
          sh 'echo $PASS'
        }
      }
    }

    stage('Approval') {
      steps {
        input message: 'Approve?', ok: 'Yes'
      }
    }
  }
}

