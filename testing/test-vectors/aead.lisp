;;;; -*- mode: lisp; indent-tabs-mode: nil -*-

(in-package :crypto-tests)

#.(loop for mode in (crypto:list-all-authenticated-encryption-modes)
        collect `(rtest:deftest ,mode
                   (run-test-vector-file ',mode *authenticated-encryption-tests*)
                   t)
          into forms
        finally (return `(progn ,@forms)))

#.(loop for mode in (crypto:list-all-authenticated-encryption-modes)
        collect `(rtest:deftest ,(crypto::symbolicate mode '#:/incremental)
                   (run-test-vector-file ',mode *authenticated-encryption-incremental-tests*)
                   t)
          into forms
        finally (return `(progn ,@forms)))

;;; GCM tag lengths (NIST SP 800-38D: 128, 120, 112, 104, 96, 64 or 32 bits)

(defun gcm-tag-length-test (length &key wrong)
  (let* ((key (make-array 16 :element-type '(unsigned-byte 8) :initial-element 1))
         (iv (make-array 12 :element-type '(unsigned-byte 8) :initial-element 2))
         (plaintext (crypto:ascii-string-to-byte-array "hello"))
         (mode (crypto:make-authenticated-encryption-mode :gcm
                                                          :cipher-name :aes
                                                          :key key
                                                          :initialization-vector iv))
         (ciphertext (crypto:encrypt-message mode plaintext))
         (tag (subseq (crypto:produce-tag mode) 0 length)))
    (when wrong
      (setf (aref tag 0) (logxor (aref tag 0) 1)))
    (handler-case
        (let ((mode (crypto:make-authenticated-encryption-mode :gcm
                                                               :tag tag
                                                               :cipher-name :aes
                                                               :key key
                                                               :initialization-vector iv)))
          (if (equalp (crypto:decrypt-message mode ciphertext) plaintext)
              :ok
              :wrong-plaintext))
      (crypto:bad-authentication-tag ()
        :bad-tag))))

(rtest:deftest gcm/valid-tag-lengths
  (mapcar #'gcm-tag-length-test '(16 15 14 13 12 8 4))
  (:ok :ok :ok :ok :ok :ok :ok))

(rtest:deftest gcm/invalid-tag-lengths
  (mapcar #'gcm-tag-length-test '(0 1 2 3 5 6 7 9 10 11))
  (:bad-tag :bad-tag :bad-tag :bad-tag :bad-tag
   :bad-tag :bad-tag :bad-tag :bad-tag :bad-tag))

(rtest:deftest gcm/wrong-truncated-tag
  (gcm-tag-length-test 12 :wrong t)
  :bad-tag)
